use super::*;
use straumr_test_support::from_hex;

#[test]
fn final_reduction_uses_shared_mask() {
    let mac = Poly1305::new(OneTimeKey::from_test_vector(&[0; 32]));
    let masks = crate::ct::barrier::count_masks(|| assert_eq!(mac.finish(), [0; 16]));
    assert_eq!(masks, 1);
    let mut small = radix26::State::new(&[0; 16]);
    let masks = crate::ct::barrier::count_masks(|| assert_eq!(small.reduce(), 0));
    assert_eq!(masks, 1);
    small.wipe();
}

#[test]
fn rfc8439_tag() {
    // RFC 8439 §2.5.2.
    let key = from_hex::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    let msg = b"Cryptographic Forum Research Group";
    let mut p = Poly1305::new(OneTimeKey::from_test_vector(&key));
    p.update(msg);
    assert_eq!(
        p.finish(),
        from_hex::<16>("a8061dc1305136c6c22b8baf0c0127a9")
    );
}

/// Independent reference: schoolbook Poly1305 over the crate's
/// `Uint`-free arithmetic - `u128` limbs are not enough for 2¹³⁰, so
/// this evaluates with a tiny 192-bit (three `u64`) big integer. Slow,
/// but unrelated to any limb layout above.
fn reference_tag(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // 192-bit helpers: value = [lo, mid, hi], little-endian limbs.
    type W = [u64; 3];
    fn add(a: W, b: W) -> W {
        let (l, c0) = a[0].overflowing_add(b[0]);
        let (m, c1a) = a[1].overflowing_add(b[1]);
        let (m, c1b) = m.overflowing_add(u64::from(c0));
        let h = a[2]
            .wrapping_add(b[2])
            .wrapping_add(u64::from(c1a))
            .wrapping_add(u64::from(c1b));
        [l, m, h]
    }
    fn sub(a: W, b: W) -> W {
        let (l, b0) = a[0].overflowing_sub(b[0]);
        let (m, b1a) = a[1].overflowing_sub(b[1]);
        let (m, b1b) = m.overflowing_sub(u64::from(b0));
        let h = a[2]
            .wrapping_sub(b[2])
            .wrapping_sub(u64::from(b1a))
            .wrapping_sub(u64::from(b1b));
        [l, m, h]
    }
    fn ge(a: W, b: W) -> bool {
        a.iter().rev().cmp(b.iter().rev()) != core::cmp::Ordering::Less
    }
    fn shl1(a: W) -> W {
        [
            a[0] << 1,
            (a[1] << 1) | (a[0] >> 63),
            (a[2] << 1) | (a[1] >> 63),
        ]
    }
    // p = 2¹³⁰ − 5.
    let p: W = [u64::MAX - 4, u64::MAX, 3];
    // a · b mod p by double-and-add, both inputs below p.
    let mulmod = |a: W, b: W| -> W {
        let mut acc: W = [0; 3];
        for i in (0..130).rev() {
            acc = shl1(acc);
            if ge(acc, p) {
                acc = sub(acc, p);
            }
            if (b[i / 64] >> (i % 64)) & 1 == 1 {
                acc = add(acc, a);
                if ge(acc, p) {
                    acc = sub(acc, p);
                }
            }
        }
        acc
    };
    let r = u128::from_le_bytes(key[..16].try_into().unwrap())
        & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
    let r: W = [r as u64, (r >> 64) as u64, 0];
    let mut h: W = [0; 3];
    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;
        let lo = u128::from_le_bytes(block[..16].try_into().unwrap());
        let m: W = [lo as u64, (lo >> 64) as u64, u64::from(block[16])];
        h = add(h, m);
        if ge(h, p) {
            h = sub(h, p);
        }
        h = mulmod(h, r);
    }
    let h = u128::from(h[0]) | (u128::from(h[1]) << 64);
    let s = u128::from_le_bytes(key[16..].try_into().unwrap());
    h.wrapping_add(s).to_le_bytes()
}

/// Every length in `0..=1024`, one-shot and under chunked streaming that
/// straddles the leftover buffer, the two-stripe / vector paths and the
/// single-block tail, must match the independent big-integer reference.
/// This pins the radix-2⁴⁴ stripe folds and, over the capability levels,
/// every vector kernel the dispatcher can pick.
#[test]
fn all_lengths_match_reference() {
    let ran = crate::cpu::observed::at_every_level("poly1305", || {
        rfc8439_tag();
        rfc8439_a3_edge_cases();
        streaming_matches_one_shot();
        lengths_match_reference();
    });
    #[cfg(target_arch = "x86_64")]
    ran.expect(
        crate::cpu::levels::Level::HASWELL,
        crate::cpu::observed::Kernel::POLY_SIMD_BLOCKS,
    )
    .expect(
        crate::cpu::levels::Level::IFMA_WITHOUT_VL,
        crate::cpu::observed::Kernel::POLY_IFMA_BLOCKS,
    );
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ran;
}

#[cfg(target_arch = "x86_64")]
fn thresholds() -> impl Iterator<Item = usize> {
    [simd::MIN_LEN.bytes(), ifma::MIN_LEN.bytes()]
        .into_iter()
        .flat_map(|n| [n - 1, n, n + 1, 2 * n + 7])
}

#[cfg(target_arch = "x86_64")]
#[test]
fn vector_thresholds_select_the_expected_kernel() {
    crate::cpu::observed::at_every_level("poly1305 thresholds", || {
        for len in thresholds() {
            let expected = if ifma::MIN_LEN.admits(len) && Avx512Ifma::get().is_some() {
                Selection::of(Avx512Ifma::get())
            } else if simd::MIN_LEN.admits(len) {
                Selection::of(Avx2::get())
            } else {
                Selection::Portable
            };
            assert_eq!(selected(len), expected, "len={len}");
        }
    });
}

/// The end of a field is where zeros up to the block would take it, and ending
/// it again changes nothing, neither in the middle of a message nor before it.
#[test]
fn aligning_pads_a_begun_block_once() {
    let key = [0x8b; 32];
    for len in 0..=33usize {
        let field = &[42; 33][..len];
        let mut padded = field.to_vec();
        padded.resize(len.next_multiple_of(16), 0);
        padded.extend(b"more");
        for times in 1..=3 {
            let mut mac = Poly1305::new(OneTimeKey::from_test_vector(&key));
            mac.update(field);
            for _ in 0..times {
                mac.align();
                assert_eq!(mac.leftover, 0);
            }
            mac.update(b"more");
            assert_eq!(mac.finish(), reference_tag(&key, &padded), "{len} {times}");
        }
    }
}

fn lengths_match_reference() {
    use alloc::vec::Vec;
    let mut state = straumr_test_support::random::Stream::seeded(0x243f_6a88_85a3_08d3);
    let mut data = Vec::new();
    let lengths = (0usize..=1024).chain([1500, 4096 + 17]);
    #[cfg(target_arch = "x86_64")]
    let lengths = lengths.chain(thresholds());
    for len in lengths {
        let mut key = [0u8; 32];
        for b in &mut key {
            *b = state.byte();
        }
        data.resize(len, 0);
        for b in &mut data {
            *b = state.byte();
        }
        let expected = reference_tag(&key, &data);

        let mut p = Poly1305::new(OneTimeKey::from_test_vector(&key));
        p.update(&data);
        assert_eq!(p.finish(), expected, "one-shot len={len}");

        // Odd-sized chunks, preceded by a tiny one so the leftover
        // buffer engages first; 48-byte chunks keep every run under the
        // two-stripe threshold on some calls and over it on others.
        let mut p = Poly1305::new(OneTimeKey::from_test_vector(&key));
        let mut rest = &data[..];
        for chunk_len in [5usize, 301, 48, 48, 257] {
            let take = chunk_len.min(rest.len());
            p.update(&rest[..take]);
            rest = &rest[take..];
        }
        p.update(rest);
        assert_eq!(p.finish(), expected, "chunked len={len}");
    }
}

/// The IFMA kernel wipes what it derives from the key as well.
#[cfg(target_arch = "x86_64")]
#[test]
fn ifma_kernel_wipes_powers_and_chains() {
    let Some(isa) = crate::cpu::granted("poly1305 wipes", Avx512Ifma::get()) else {
        return;
    };
    let mut st = imp::State::new(&[0xff; 16]);
    let wiped = crate::cpu::count_wiped(|| {
        super::ifma::blocks(isa, &mut st, &[[0x55; 128]; 8]);
    });
    st.wipe();
    // Four powers, step and its multiples, four accumulators and fold.
    assert_eq!(wiped, 4 * 3 + 3 + 2 + 4 * 3 + 3);
}

/// The AVX2 kernel makes three multipliers of the powers of `r` (r⁸ in
/// every lane, r⁸ to r⁵, and r⁴ to r¹), each five limbs and four
/// wrap-around limbs, plus two five-limb accumulators. All are wiped.
#[cfg(target_arch = "x86_64")]
#[test]
fn avx2_kernel_wipes_its_powers() {
    let Some(isa) = crate::cpu::granted("poly1305 wipes", Avx2::get()) else {
        return;
    };
    let mut st = imp::State::new(&[0xff; 16]);
    let wiped = crate::cpu::count_wiped(|| {
        super::simd::blocks(isa, &mut st, &[[0x55; 128]; 2]);
    });
    st.wipe();
    assert_eq!(wiped, 3 * (5 + 4) + 2 * 5);
}

/// Exercise both x86-64 state conversions even on CPUs without SIMD
/// acceleration and on builds with 32-bit pointers.
#[cfg(target_arch = "x86_64")]
#[test]
fn x86_state_roundtrips_both_vector_formats() {
    let mut st = imp::State::new(&[0xff; 16]);
    st.block(Block::complete(&[0xff; 16]));
    let expected = st.reduce();
    let mut copy = imp::State::new(&[0xff; 16]);
    copy.set_h26(st.h26());
    assert_eq!(copy.reduce(), expected);
    st.block(Block::complete(&[0x55; 16]));
    copy.set_h44(st.h44());
    assert_eq!(copy.reduce(), st.reduce());
    st.wipe();
    copy.wipe();
}

/// Each x86_64 vector tier, driven directly (so an IFMA host still tests
/// the AVX2 kernel at lengths where the dispatcher would not pick it), must
/// produce the exact scalar tag for every length in `0..=1100`, for
/// large messages and for extreme limbs, with the kernel entered both
/// from a zero and from a non-zero accumulator. Then the dispatcher
/// itself, under one-shot and odd-sized streaming updates that straddle
/// the leftover buffer, the vector thresholds and the scalar tail.
#[cfg(target_arch = "x86_64")]
#[test]
fn simd_matches_scalar() {
    use alloc::vec::Vec;
    let ifma = crate::cpu::granted("poly1305 vs scalar", Avx512Ifma::get());
    let avx2 = crate::cpu::granted("poly1305 vs scalar", Avx2::get());

    let mut state = straumr_test_support::random::Stream::seeded(0x243f_6a88_85a3_08d3);
    let mut fill = |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            *b = state.byte();
        }
    };

    // Scalar oracle: updates of under 128 bytes never reach a vector
    // kernel (every vector path needs at least one 128-byte group).
    let scalar_tag = |key: &[u8; 32], data: &[u8]| -> [u8; 16] {
        let mut p = Poly1305::new(OneTimeKey::from_test_vector(key));
        for chunk in data.chunks(48) {
            p.update(chunk);
        }
        p.finish()
    };
    // `pre` bytes (a multiple of 16) through the scalar path, then the
    // whole 128-byte groups through each kernel, then the rest through
    // the scalar path again.
    let check = |key: &[u8; 32], data: &[u8], pre: usize, want: [u8; 16]| {
        let forced = |kernel: &dyn Fn(&mut imp::State, &[[u8; 128]])| {
            let mut p = Poly1305::new(OneTimeKey::from_test_vector(key));
            let (head, rest) = data.split_at(pre.min(data.len() & !15));
            p.update(head);
            let (groups, rest) = rest.as_chunks::<128>();
            if !groups.is_empty() {
                kernel(&mut p.st, groups);
            }
            for chunk in rest.chunks(48) {
                p.update(chunk);
            }
            p.finish()
        };
        let len = data.len();
        if let Some(isa) = ifma {
            let got = forced(&|st, groups| super::ifma::blocks(isa, st, groups));
            assert_eq!(got, want, "ifma len={len} pre={pre}");
        }
        if let Some(isa) = avx2 {
            let got = forced(&|st, groups| super::simd::blocks(isa, st, groups));
            assert_eq!(got, want, "avx2 len={len} pre={pre}");
        }
    };

    // Extreme limbs: the largest clamped `r` with all-ones data keeps
    // every lazy carry at its bound.
    for len in [384usize, 512, 1024 + 15, 4096 + 128, 65536] {
        let key = [0xffu8; 32];
        let data = std::vec![0xffu8; len];
        let expected = scalar_tag(&key, &data);
        assert_eq!(expected, reference_tag(&key, &data), "oracle len={len}");
        for pre in [0usize, 16] {
            check(&key, &data, pre, expected);
        }
    }

    let mut data = Vec::new();
    for len in (0usize..=1100)
        .chain([2048 + 5, 4096, 16384 + 13, 65536 + 17, 100_003])
        .chain(thresholds())
    {
        let mut key = [0u8; 32];
        fill(&mut key);
        data.resize(len, 0);
        fill(&mut data);

        let expected = scalar_tag(&key, &data);

        for pre in [0usize, 16, 48] {
            check(&key, &data, pre, expected);
        }

        // One-shot through the dispatcher.
        let mut p = Poly1305::new(OneTimeKey::from_test_vector(&key));
        p.update(&data);
        assert_eq!(p.finish(), expected, "one-shot len={len}");

        // Odd-sized chunks large enough to keep hitting the vector
        // paths, preceded by a tiny chunk so the leftover buffer engages
        // first.
        let mut p = Poly1305::new(OneTimeKey::from_test_vector(&key));
        let mut rest = &data[..];
        for chunk_len in [5usize, 301, 4096 + 63, 257] {
            let take = chunk_len.min(rest.len());
            p.update(&rest[..take]);
            rest = &rest[take..];
        }
        p.update(rest);
        assert_eq!(p.finish(), expected, "chunked len={len}");

        // A cycle of odd chunk sizes either side of every threshold
        // (16-byte blocks, 128-byte groups, the IFMA minimum).
        let mut p = Poly1305::new(OneTimeKey::from_test_vector(&key));
        let mut rest = &data[..];
        for chunk_len in [1usize, 15, 17, 127, 129, 383, 385, 3, 1023].iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let take = (*chunk_len).min(rest.len());
            p.update(&rest[..take]);
            rest = &rest[take..];
        }
        assert_eq!(p.finish(), expected, "odd-chunked len={len}");
    }
}

/// RFC 8439 Appendix A.3 edge-case vectors. The §2.5.2 example above
/// never reaches the interesting part of `finish`: these are the
/// published probes for a partially reduced accumulator that is still
/// above `p`, for the `+ s` addition overflowing 2¹²⁸, for a carry out of
/// an all-ones limb, and for a polynomial result landing exactly on
/// `2¹³⁰ − 5` / `2¹³⁰ − 6` (the constant-time `h − p` select).
#[test]
fn rfc8439_a3_edge_cases() {
    fn tag(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
        let mut p = Poly1305::new(OneTimeKey::from_test_vector(key));
        p.update(msg);
        let tag = p.finish();

        // Run the 32-bit reduction against the same vectors on every host.
        let mut small = radix26::State::new(key[..16].try_into().unwrap());
        let (blocks, tail) = msg.as_chunks::<16>();
        assert!(tail.is_empty());
        for block in blocks {
            small.block(Block::complete(block));
        }
        let pad = u128::from_le_bytes(key[16..].try_into().unwrap());
        assert_eq!(small.reduce().wrapping_add(pad).to_le_bytes(), tag);
        small.wipe();
        tag
    }
    let r2 = from_hex::<16>("02000000000000000000000000000000");
    let r1 = from_hex::<16>("01000000000000000000000000000000");
    let ones = [0xffu8; 16];
    let mut key = [0u8; 32];

    // Test Vector #1: all-zero key and message → all-zero tag.
    assert_eq!(tag(&key, &[0u8; 64]), [0u8; 16]);

    // #5: r = 2, s = 0, one all-ones block. h = 2·(2¹²⁹ − 1) mod p = 3.
    key[..16].copy_from_slice(&r2);
    key[16..].fill(0);
    assert_eq!(
        tag(&key, &ones),
        from_hex::<16>("03000000000000000000000000000000")
    );

    // #6: r = 2, s = 2¹²⁸ − 1, message block 2: the `+ s` step overflows
    // 2¹²⁸ and must wrap.
    key[16..].copy_from_slice(&ones);
    assert_eq!(
        tag(&key, &r2),
        from_hex::<16>("03000000000000000000000000000000")
    );

    // #7: r = 1, s = 0, three blocks: an all-ones data limb with a carry
    // arriving from the limb below.
    key[..16].copy_from_slice(&r1);
    key[16..].fill(0);
    let msg7 = from_hex::<48>(
        "ffffffffffffffffffffffffffffffff\
         f0ffffffffffffffffffffffffffffff\
         11000000000000000000000000000000",
    );
    assert_eq!(
        tag(&key, &msg7),
        from_hex::<16>("05000000000000000000000000000000")
    );

    // #8: r = 1, s = 0: the polynomial result is exactly 2¹³⁰ − 5, which
    // must reduce to zero.
    let msg8 = from_hex::<48>(
        "ffffffffffffffffffffffffffffffff\
         fbfefefefefefefefefefefefefefefe\
         01010101010101010101010101010101",
    );
    assert_eq!(tag(&key, &msg8), [0u8; 16]);

    // #9: r = 2, s = 0: the polynomial result is exactly 2¹³⁰ − 6, one
    // below p, so the `h − p` candidate must be rejected.
    key[..16].copy_from_slice(&r2);
    assert_eq!(
        tag(&key, &from_hex::<16>("fdffffffffffffffffffffffffffffff")),
        from_hex::<16>("faffffffffffffffffffffffffffffff")
    );
}

#[test]
fn streaming_matches_one_shot() {
    let key = from_hex::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    let msg = b"Cryptographic Forum Research Group";
    let mut split = Poly1305::new(OneTimeKey::from_test_vector(&key));
    split.update(&msg[..7]);
    split.update(&msg[7..16]);
    split.update(&msg[16..]);
    assert_eq!(
        split.finish(),
        from_hex::<16>("a8061dc1305136c6c22b8baf0c0127a9")
    );
}

#[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
#[test]
fn empty_batches_preserve_the_accumulator() {
    let key = [0x8b; 32];
    let mut mac = Poly1305::new(OneTimeKey::from_test_vector(&key));
    mac.update(&[42; 16]);
    mac.st.blocks4(&[]);
    mac.st.blocks2(&[]);
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(isa) = Avx2::get() {
            simd::blocks(isa, &mut mac.st, &[]);
        }
        if let Some(isa) = Avx512Ifma::get() {
            ifma::blocks(isa, &mut mac.st, &[]);
        }
    }
    assert_eq!(mac.finish(), reference_tag(&key, &[42; 16]));
}
