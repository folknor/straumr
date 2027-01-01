use super::*;
use crate::hash::Digest;
use straumr_test_support::from_hex;

/// The hardware SHA-1 compression must produce identical state to the
/// software path for every block, across all initial-state / message
/// combinations exercised here. Runs only where the extension exists.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn sha1_hardware_matches_software() {
    let isa = crate::cpu::granted("sha1 vs software", super::ShaIsa::get());
    let Some(isa) = isa else { return };
    let mut s = straumr_test_support::random::Stream::seeded(0x9e37_79b9_7f4a_7c15);
    let mut next = || s.word();
    for _ in 0..2000 {
        let mut h_sw = IV;
        for (j, v) in h_sw.iter_mut().enumerate() {
            if j % 3 == 0 {
                *v = next() as u32;
            }
        }
        let h_hw = h_sw;
        let mut block = [0u8; 64];
        next(); // advance
        for b in &mut block {
            *b = (next() >> 24) as u8;
        }
        let mut a = h_sw;
        let mut b = h_hw;
        compress_soft(&mut a, &block);
        super::hardware::compress_sha1_blocks(isa, &mut b, core::slice::from_ref(&block));
        assert_eq!(a, b, "HW/soft mismatch");
    }
    // Multi-block kernel: the register-resident `compress_sha1_blocks` over a
    // run of N blocks must equal looping `compress_soft` block-by-block, from
    // an arbitrary (non-IV) start state. Directly pins the cross-block
    // feed-forward in the multi-block path (on x86 that includes the
    // `sha1nexte`-based recovery of the carried `e`).
    for nblocks in [1usize, 2, 5, 16] {
        let mut start = IV;
        for v in &mut start {
            *v ^= next() as u32;
        }
        let mut blocks = alloc::vec![0u8; nblocks * 64];
        for b in &mut blocks {
            *b = (next() >> 24) as u8;
        }
        let mut h_hw = start;
        super::hardware::compress_sha1_blocks(isa, &mut h_hw, blocks.as_chunks().0);
        let mut h_sw = start;
        for chunk in blocks.as_chunks::<64>().0 {
            compress_soft(&mut h_sw, chunk);
        }
        assert_eq!(h_hw, h_sw, "multi-block HW/soft mismatch (n={nblocks})");
    }

    // Multi-block consistency through the public API vs a forced-software
    // recomputation: the dispatcher (HW here) must equal the soft digest.
    let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
    let hw = sha1(&data);
    // Recompute purely in software by feeding compress_soft directly.
    let mut h = IV;
    let mut buf = data.clone();
    let bitlen = (buf.len() as u64) * 8;
    // Keep the padding independent of the streaming digest under test.
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in buf.as_chunks::<64>().0 {
        compress_soft(&mut h, chunk);
    }
    let mut soft = [0u8; 20];
    for (o, w) in soft.as_chunks_mut::<4>().0.iter_mut().zip(h.iter()) {
        *o = w.to_be_bytes();
    }
    assert_eq!(hw, soft, "dispatched digest must equal software digest");
}

/// Streaming through awkward chunk boundaries must match the one-shot digest,
/// exercising the partial-block top-up around the bulk multi-block path.
#[test]
fn streaming_matches_oneshot() {
    let msg: &[u8] = b"The quick brown fox jumps over the lazy dog";
    let one = sha1(msg);
    let mut h = Sha1::new();
    for &byte in msg {
        h.update(&[byte]);
    }
    assert_eq!(h.finalize(), one);

    let big = [0x5au8; 200];
    let oneshot = sha1(&big);
    let mut h = Sha1::new();
    h.update(&big[..1]);
    h.update(&big[1..63]);
    h.update(&big[63..130]);
    h.update(&big[130..]);
    assert_eq!(h.finalize(), oneshot);
}

crate::cpu::observed::kernel_suite! {
    fn known_answers_at_every_level => vectors;
    "x86_64" {
        COMPRESS_SHA1_BLOCKS: SHA;
    }
    "aarch64" {
        COMPRESS_SHA1_BLOCKS: SHA;
    }
}
/// The known answers at every capability level.
fn vectors() -> crate::cpu::observed::Coverage {
    crate::cpu::observed::at_every_level("sha1", || {
        fips_vectors();
        streaming_matches_oneshot();
    })
}

#[test]
fn fips_vectors() {
    assert_eq!(
        sha1(b""),
        from_hex::<20>("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    );
    assert_eq!(
        sha1(b"abc"),
        from_hex::<20>("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    assert_eq!(
        sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        from_hex::<20>("84983e441c3bd26ebaae4aa1f95129e5e54670f1")
    );
}

#[test]
fn one_million_a() {
    let mut h = Sha1::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        h.update(&chunk);
    }
    assert_eq!(
        h.finalize(),
        from_hex::<20>("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
    );
}
