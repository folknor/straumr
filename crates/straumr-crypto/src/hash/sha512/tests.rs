use super::*;
use crate::hash::Digest;
use straumr_test_support::from_hex;

/// The published digests of the message "abc".
fn sha512_of_abc() -> [u8; 64] {
    from_hex(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    )
}
fn sha384_of_abc() -> [u8; 48] {
    from_hex(
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7",
    )
}

/// FIPS 180-4 section 6.4.2 as written: the whole schedule first, then 80
/// rounds shifting all eight variables. The reference every kernel and the
/// portable path are compared with; it shares nothing with them but
/// `K512`.
fn textbook(h: &mut [u64; 8], data: &[[u8; 128]]) {
    for block in data {
        let mut w = [0u64; 80];
        for (word, chunk) in w.iter_mut().zip(block.as_chunks::<8>().0) {
            *word = u64::from_be_bytes(*chunk);
        }
        for t in 16..80 {
            let (x, y) = (w[t - 15], w[t - 2]);
            let s0 = x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
            let s1 = y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let mut v = *h;
        for t in 0..80 {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K512[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (x, y) in h.iter_mut().zip(v) {
            *x = x.wrapping_add(y);
        }
    }
}

/// Reference digest that bypasses every dispatched backend: the padding
/// done by hand and each block through the portable
/// [`compress512_soft_blocks`] - the portable path, forced.
fn software_digest(iv: [u64; 8], data: &[u8], out_len: usize) -> alloc::vec::Vec<u8> {
    let mut h = iv;
    let mut buf = data.to_vec();
    let bitlen = (buf.len() as u128) * 8;
    buf.push(0x80);
    while buf.len() % 128 != 112 {
        buf.push(0);
    }
    buf.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in buf.as_chunks::<128>().0 {
        compress512_soft_blocks(&mut h, core::slice::from_ref(chunk));
    }
    let mut out = alloc::vec::Vec::new();
    for w in h {
        out.extend_from_slice(&w.to_be_bytes());
    }
    out.truncate(out_len);
    out
}

/// Deterministic test bytes.
fn test_bytes(len: usize, seed: u64) -> alloc::vec::Vec<u8> {
    let mut s = straumr_test_support::random::Stream::seeded(seed);
    (0..len).map(|_| s.byte()).collect()
}

/// One-shot and streamed digests of `data` through the dispatched path
/// (whatever this CPU selects) must equal the portable reference, for all
/// variants. Streaming uses odd chunk sizes so that blocks straddle
/// `update` calls and the bulk path sees both even and odd block counts.
fn check_all_variants(data: &[u8]) {
    fn streamed<D: Digest>(data: &[u8], chunks: &[usize]) -> alloc::vec::Vec<u8> {
        let mut d = D::new();
        let mut rest = data;
        let mut i = 0;
        while !rest.is_empty() {
            let n = chunks[i % chunks.len()].min(rest.len());
            d.update(&rest[..n]);
            rest = &rest[n..];
            i += 1;
        }
        d.finalize().as_ref().to_vec()
    }
    fn one<D: Digest>(iv: [u64; 8], data: &[u8]) {
        let want = software_digest(iv, data, D::OUTPUT_LEN);
        assert_eq!(
            D::digest(data).as_ref(),
            &want[..],
            "one-shot, len {}",
            data.len()
        );
        for chunks in [
            &[1usize][..],
            &[7, 129, 3],
            &[127, 255, 1, 384],
            &[1000, 13],
        ] {
            assert_eq!(
                streamed::<D>(data, chunks),
                want,
                "streamed {chunks:?}, len {}",
                data.len()
            );
        }
    }
    one::<Sha512>(H512, data);
    one::<Sha384>(H384, data);
}

crate::cpu::observed::kernel_suite! {
    fn dispatched_digest_at_every_level => digests;
    "x86_64" {
        SHA512_XMM_COMPRESS_BLOCKS_AVX: SANDYBRIDGE;
        SHA512_X86_COMPRESS_BLOCKS_AVX2: HASWELL;
        SHA512_X86_COMPRESS_BLOCKS_AVX512: SKYLAKE_X;
    }
    "aarch64" {
        SHA512_ARM_COMPRESS512_BLOCKS: SHA512_ONLY, ARMV8_SHA512;
    }
}
/// The known answers and the portable comparison at every capability
/// level. HMAC and short messages compress one block at a time, long ones
/// many, and the two can pick different kernels.
fn digests() -> crate::cpu::observed::Coverage {
    crate::cpu::observed::at_every_level("sha512", || {
        sha512_vectors();
        sha384_vectors();
        streaming_matches_oneshot();
        let data = test_bytes(1300, 0x5eed);
        for len in [0, 111, 112, 127, 128, 129, 255, 256, 257, 640, 1300] {
            check_all_variants(&data[..len]);
        }
    })
}

#[test]
fn dispatched_matches_portable_short_lengths() {
    let data = test_bytes(600, 0x5eed);
    for len in 0..=600 {
        check_all_variants(&data[..len]);
    }
}

#[test]
fn dispatched_matches_portable_large() {
    for len in [4096 + 17, 65_536, 100_003, (1 << 20) + 128 * 3 + 5] {
        check_all_variants(&test_bytes(len, 0xbeef ^ len as u64));
    }
}

/// Each kernel (not just the one this CPU dispatches to) and the portable
/// path must give the published digests of one block, and equal the
/// textbook loop for random states and 0-7 blocks, which covers the paired
/// and the odd-last-block paths, at 16 offsets into an allocation. The
/// input ends exactly at the end of its heap allocation. Where there are no
/// Arm instructions their kernel runs over a model of them.
///
/// `scripts/ci_required_tests.py` requires this one on macOS.
#[test]
fn every_kernel_matches_the_textbook_loop() {
    type Kernel = fn(&mut [u64; 8], &[[u8; 128]]);
    let mut kernels: alloc::vec::Vec<(&str, Kernel)> =
        alloc::vec![("portable", compress512_soft_blocks)];
    #[cfg(not(target_arch = "aarch64"))]
    kernels.push(("sha3, modelled", super::arm_sha512::compress512));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    macro_rules! kernel {
        ($token:ident, $entry:path) => {
            use crate::cpu::$token;
            if let Some(isa) = crate::cpu::granted("sha512 vs textbook", $token::get()) {
                kernels.push((crate::cpu::Isa::of(isa).name(), |h, data| {
                    $entry($token::get().unwrap(), h, data);
                }));
            }
        };
    }
    #[cfg(target_arch = "aarch64")]
    kernel!(ArmSha512, super::arm_sha512::compress512_blocks);
    #[cfg(target_arch = "x86_64")]
    kernel!(Avx2Bmi, x86_avx2_bmi_avx512vl_bmi::compress_blocks_avx2);
    #[cfg(target_arch = "x86_64")]
    kernel!(
        Avx512VlBmi,
        x86_avx2_bmi_avx512vl_bmi::compress_blocks_avx512
    );
    #[cfg(target_arch = "x86_64")]
    kernel!(Avx, x86_avx::compress_blocks_avx);
    let mut s = straumr_test_support::random::Stream::seeded(0x0123_4567_89ab_cdef);
    let mut next = || s.word();
    for (name, kernel) in kernels {
        // FIPS 180-4's message "abc", padded by hand.
        let mut abc = [0; 128];
        abc[..4].copy_from_slice(b"abc\x80");
        abc[127] = 24;
        for (iv, want) in [(H512, &sha512_of_abc()[..]), (H384, &sha384_of_abc()[..])] {
            let mut h = iv;
            kernel(&mut h, core::slice::from_ref(&abc));
            let digest: alloc::vec::Vec<u8> = h.iter().flat_map(|w| w.to_be_bytes()).collect();
            assert_eq!(&digest[..want.len()], want, "sha512 {name}, abc");
        }
        // Every other round is a single block.
        for round in 0..2048 {
            let blocks = if round % 2 == 0 { 1 } else { round / 2 % 8 };
            let offset = round / 16 % 16;
            let data: alloc::boxed::Box<[u8]> =
                (0..offset + 128 * blocks).map(|_| next() as u8).collect();
            let iv: [u64; 8] = core::array::from_fn(|_| next());
            let mut want = iv;
            textbook(&mut want, data[offset..].as_chunks().0);
            let mut got = iv;
            kernel(&mut got, data[offset..].as_chunks().0);
            assert_eq!(got, want, "sha512 {name}, {blocks} blocks at {offset}");
        }
    }
}

#[test]
fn sha512_vectors() {
    assert_eq!(
        sha512(b""),
        from_hex::<64>(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
    );
    assert_eq!(sha512(b"abc"), sha512_of_abc());
}

#[test]
fn sha512_one_million_a() {
    let mut h = Sha512::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        h.update(&chunk);
    }
    assert_eq!(
        h.finalize(),
        from_hex::<64>(
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb\
             de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        )
    );
}

#[test]
fn sha384_vectors() {
    assert_eq!(
        sha384(b""),
        from_hex::<48>(
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
             274edebfe76f65fbd51ad2f14898b95b"
        )
    );
    assert_eq!(sha384(b"abc"), sha384_of_abc());
}

#[test]
fn streaming_matches_oneshot() {
    // ~1.5 blocks, exercising the 112-byte length-field boundary handling.
    let big = [0xa5u8; 250];
    let oneshot = sha512(&big);
    let mut h = Sha512::new();
    h.update(&big[..1]);
    h.update(&big[1..111]);
    h.update(&big[111..200]);
    h.update(&big[200..]);
    assert_eq!(h.finalize(), oneshot);
}
