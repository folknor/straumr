use super::*;
use crate::hash::Digest;
use straumr_test_support::from_hex;

/// FIPS 180-4 section 6.2.2 as written: the whole schedule first, then 64
/// rounds shifting all eight variables. The reference every compression
/// path is compared with; it shares nothing with them but `K256`.
fn textbook(h: &mut [u32; 8], data: &[[u8; 64]]) {
    for block in data {
        let mut w = [0u32; 64];
        for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*chunk);
        }
        for t in 16..64 {
            let (x, y) = (w[t - 15], w[t - 2]);
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let mut v = *h;
        for t in 0..64 {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K256[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (x, y) in h.iter_mut().zip(v) {
            *x = x.wrapping_add(y);
        }
    }
}

/// Every compression path this CPU can run (not just the dispatched one)
/// must equal the textbook loop: random states, 0 to 9 blocks, every
/// input alignment within a vector. The input ends exactly at the end of
/// its heap allocation.
#[test]
fn every_kernel_matches_the_textbook_loop() {
    type Kernel = fn(&mut [u32; 8], &[[u8; 64]]);
    let mut kernels = alloc::vec::Vec::<(&str, Kernel)>::new();
    kernels.extend([("portable", compress256_soft_blocks as Kernel)]);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    macro_rules! kernel {
        ($token:ty, $entry:path) => {
            if let Some(isa) = crate::cpu::granted("sha256 vs textbook", <$token>::get()) {
                kernels.push((crate::cpu::Isa::of(isa).name(), |h, data| {
                    $entry(<$token>::get().unwrap(), h, data);
                }));
            }
        };
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel!(super::ShaIsa, super::hardware::compress256_blocks);
    #[cfg(target_arch = "x86_64")]
    kernel!(crate::cpu::Ssse3, x86_ssse3_avx::compress_blocks_ssse3);
    #[cfg(target_arch = "x86_64")]
    kernel!(crate::cpu::Avx, x86_ssse3_avx::compress_blocks_avx);
    let mut s = straumr_test_support::random::Stream::seeded(0x9e37_79b9_7f4a_7c15);
    let mut next = || s.word();
    for (name, kernel) in kernels {
        for round in 0..640 {
            let (blocks, offset) = (round % 10, round / 10 % 16);
            let data: alloc::boxed::Box<[u8]> = (0..offset + 64 * blocks)
                .map(|_| (next() >> 24) as u8)
                .collect();
            let iv: [u32; 8] = core::array::from_fn(|_| next() as u32);
            let (mut want, mut got) = (iv, iv);
            textbook(&mut want, data[offset..].as_chunks().0);
            kernel(&mut got, data[offset..].as_chunks().0);
            assert_eq!(got, want, "sha256 {name}, {blocks} blocks at {offset}");
        }
    }
}

crate::cpu::observed::kernel_suite! {
    fn dispatched_digest_at_every_level => digests;
    "x86_64" {
        COMPRESS256_BLOCKS: SHA;
        SHA256_XMM_COMPRESS_BLOCKS_SSSE3: WESTMERE;
        SHA256_XMM_COMPRESS_BLOCKS_AVX: SANDYBRIDGE;
    }
    "aarch64" {
        COMPRESS256_BLOCKS: SHA;
    }
}
/// The known answers and the textbook comparison at every capability
/// level.
fn digests() -> crate::cpu::observed::Coverage {
    crate::cpu::observed::at_every_level("sha256", || {
        sha256_vectors();
        streaming_matches_oneshot();
        dispatched_digest_matches_the_textbook_loop();
    })
}

/// The dispatched digest, one-shot and streamed, equals the textbook loop
/// over hand-made padding, across the padding boundaries.
fn dispatched_digest_matches_the_textbook_loop() {
    let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i * 7 + i / 256) as u8).collect();
    for len in (0..300).chain([999, 1000]) {
        let data = &data[..len];
        let mut buf = data.to_vec();
        buf.push(0x80);
        while buf.len() % 64 != 56 {
            buf.push(0);
        }
        buf.extend_from_slice(&(len as u64 * 8).to_be_bytes());
        let mut h = H256;
        textbook(&mut h, buf.as_chunks().0);
        let mut want = [0u8; 32];
        for (o, w) in want.as_chunks_mut::<4>().0.iter_mut().zip(h) {
            *o = w.to_be_bytes();
        }
        assert_eq!(sha256(data), want, "one-shot, len {len}");
        for chunk in [1usize, 63, 65, 130] {
            let mut d = Sha256::new();
            data.chunks(chunk).for_each(|c| d.update(c));
            assert_eq!(d.finalize(), want, "chunks of {chunk}, len {len}");
        }
    }
}

#[test]
fn sha256_vectors() {
    assert_eq!(
        sha256(b""),
        from_hex::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        sha256(b"abc"),
        from_hex::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    // 56 bytes: forces a second padding block.
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        from_hex::<32>("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
}

#[test]
fn sha256_one_million_a() {
    let mut h = Sha256::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        h.update(&chunk);
    }
    assert_eq!(
        h.finalize(),
        from_hex::<32>("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
    );
}

#[test]
fn streaming_matches_oneshot() {
    let msg: &[u8] = b"The quick brown fox jumps over the lazy dog";
    let one = sha256(msg);
    // Feed one byte at a time.
    let mut h = Sha256::new();
    for &byte in msg {
        h.update(&[byte]);
    }
    assert_eq!(h.finalize(), one);

    // Feed in awkward chunk boundaries around the block size.
    let big = [0x5au8; 200];
    let oneshot = sha256(&big);
    let mut h = Sha256::new();
    h.update(&big[..1]);
    h.update(&big[1..63]);
    h.update(&big[63..130]);
    h.update(&big[130..]);
    assert_eq!(h.finalize(), oneshot);
}
