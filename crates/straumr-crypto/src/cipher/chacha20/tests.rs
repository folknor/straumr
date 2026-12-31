use super::*;
use straumr_test_support::from_hex;

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
#[test]
fn vector_state_is_wiped() {
    crate::cpu::levels::at_every_level("chacha20 wipes", || {
        let cipher = ChaCha20::new(&straumr_base::wipe::Zeroizing::new([0; 32]));
        let minimum = match cipher.backend.kernel(192) {
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx512f(_) | Kernel::Avx2(_) => 16,
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx(_) | Kernel::Ssse3(_) => 32,
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Kernel::Neon(_) => 32,
            Kernel::Scalar => return,
        };
        // Three blocks force a partial pass on both wide kernels.
        let mut buf = [0; 192];
        let wiped = crate::cpu::count_wiped(|| {
            cipher.apply_keystream(Nonce96([0; 12]), BlockCounter::PAYLOAD, &mut buf);
        });
        assert!(wiped >= minimum);
    });
}

#[test]
fn rfc8439_block_function() {
    // RFC 8439 §2.3.2.
    let key = from_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let nonce = from_hex::<12>("000000090000004a00000000");
    let c = ChaCha20::new(&straumr_base::wipe::Zeroizing::new(key));
    let block = c.block(Nonce96(nonce), BlockCounter::PAYLOAD);
    assert_eq!(
        block,
        from_hex::<64>(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        )
    );
}

#[test]
fn rfc8439_encryption() {
    // RFC 8439 §2.4.2: encrypt the sunscreen plaintext at initial counter 1.
    let key = from_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let nonce = from_hex::<12>("000000000000004a00000000");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.";
    let mut buf = plaintext.to_vec();
    ChaCha20::new(&straumr_base::wipe::Zeroizing::new(key)).apply_keystream(
        Nonce96(nonce),
        BlockCounter::PAYLOAD,
        &mut buf,
    );
    let expected = from_hex::<114>(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
         f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
         07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
         5af90bbf74a35be6b40b8eedf2785e42874d",
    );
    assert_eq!(buf, expected);

    // Keystream is its own inverse: re-applying recovers the plaintext.
    ChaCha20::new(&straumr_base::wipe::Zeroizing::new(key)).apply_keystream(
        Nonce96(nonce),
        BlockCounter::PAYLOAD,
        &mut buf,
    );
    assert_eq!(buf, plaintext);
}

/// Key `00..1f`, 24-byte nonce `40..57` (prefixes used for the shorter
/// nonces) and the message `00 01 .. c7`: the inputs of the libsodium
/// 1.0.20 / OpenSSL 3.5 cross-check vectors below.
fn xcheck_inputs() -> ([u8; 32], [u8; 24], [u8; 200]) {
    (
        core::array::from_fn(|i| i as u8),
        core::array::from_fn(|i| 0x40 + i as u8),
        core::array::from_fn(|i| i as u8),
    )
}

/// `crypto_stream_chacha20_ietf_xor_ic` from libsodium.
#[test]
fn ietf_matches_libsodium() {
    let (key, nonce, msg) = xcheck_inputs();
    let n12: [u8; 12] = nonce[..12].try_into().unwrap();
    let mut buf = msg;
    ChaCha20::new(&straumr_base::wipe::Zeroizing::new(key))
        .try_apply_keystream(Nonce96(n12), BlockCounter(7), &mut buf)
        .unwrap();
    assert_eq!(
        buf,
        from_hex::<200>(
            "92a0a025fa40cbf99f10c1feac62539159a1a44e2b12eb2abe953cc1a80c23fb\
             445d85e8adc5d6297243ac0e790af863731b8d4fe146d58d3564228a40c8c214\
             a35b056c6f2e046319d636e931f5c2f334695b990a3e66f1d432b59ecd92733d\
             9b48b6ef40a4ec3979ecc7997398beb1cb2e1bb636d9789c9bb821c9d95c5010\
             8def3f7d8324304ab42e80e55ce36d4b5331ee6a5cbccab86ae2cb8764692c70\
             8946cd0b7e926a0f8527c9e0b452391d91fbeecf4023443d9ae4c522250cb23c\
             c87d9a723f53f1d3"
        )
    );
}

#[test]
fn ietf_overflow() {
    let exhausted = BlockCounter(u64::from(u32::MAX)).advance(1);
    assert_eq!(capacity(exhausted), 0);
    assert_eq!(capacity(BlockCounter::PAYLOAD), (1u64 << 38) - 64);
    assert_eq!(capacity(BlockCounter(u64::from(u32::MAX))), 64);
    let (key, nonce, msg) = xcheck_inputs();
    let n12: [u8; 12] = nonce[..12].try_into().unwrap();
    let c = ChaCha20::new(&straumr_base::wipe::Zeroizing::new(key));

    // The last block of the 32-bit range is fine ...
    let mut buf = [0u8; 64];
    c.try_apply_keystream(Nonce96(n12), BlockCounter(u64::from(u32::MAX)), &mut buf)
        .unwrap();
    assert_eq!(
        buf,
        c.block(Nonce96(n12), BlockCounter(u64::from(u32::MAX)))
    );
    // ... one byte more is not, and leaves the buffer alone.
    let mut buf = msg;
    assert_eq!(
        c.try_apply_keystream(Nonce96(n12), BlockCounter(0xffff_fffe), &mut buf),
        Err(CounterOverflow)
    );
    assert_eq!(buf, msg);
    let mut short = [0u8; 65];
    assert_eq!(
        c.try_apply_keystream(Nonce96(n12), exhausted, &mut short[..1]),
        Err(CounterOverflow)
    );
    assert_eq!(short, [0; 65]);
    assert_eq!(
        c.try_apply_keystream(Nonce96(n12), BlockCounter(u64::from(u32::MAX)), &mut short),
        Err(CounterOverflow)
    );
}

/// Every wide keystream this CPU has, called directly and not only the
/// one the dispatcher would pick, must equal the scalar block path for
/// every length in `0..=1100` and for multi-pass buffers, including
/// partial blocks and partial passes, and across counter values near the
/// 32-bit boundary.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
#[test]
fn every_kernel_matches_scalar() {
    use alloc::vec::Vec;
    type Kernel<'a> =
        &'a dyn Fn(&[u32; 8], Nonce96, BlockCounter, &mut [u8]) -> (usize, BlockCounter);
    // Name, the longest tail it may leave to the scalar loop, the kernel.
    let mut kernels: Vec<(&str, usize, Kernel<'_>)> = Vec::new();
    macro_rules! kernel {
        ($token:ident, $tail:expr, $name:literal, $entry:path) => {
            let token = crate::cpu::$token::get();
            let run = |key: &[u32; 8], nonce: Nonce96, ctr: BlockCounter, buf: &mut [u8]| {
                let len = buf.len();
                let progress = $entry(token.unwrap(), key, nonce, ctr, buf);
                (len - progress.tail.len(), progress.next)
            };
            if crate::cpu::report_kernel(
                "chacha20",
                &concat!($name, " kernel vs scalar"),
                token.is_some(),
            ) {
                kernels.push(($name, $tail, &run));
            }
        };
    }
    #[cfg(target_arch = "x86_64")]
    kernel!(
        Ssse3,
        super::xmm::MIN_LEN.bytes() - 1,
        "ssse3 4-wide",
        super::xmm::apply_ssse3
    );
    #[cfg(target_arch = "x86_64")]
    kernel!(
        Avx,
        super::xmm::MIN_LEN.bytes() - 1,
        "avx 4-wide",
        super::xmm::apply_avx
    );
    #[cfg(target_arch = "x86_64")]
    kernel!(
        Avx2,
        super::simd::MIN_LEN.bytes() - 1,
        "avx2 8-wide",
        super::simd::apply_keystream
    );
    #[cfg(target_arch = "x86_64")]
    kernel!(
        Avx512f,
        super::simd512::MIN_LEN.bytes() - 1,
        "avx512 16-wide",
        super::simd512::apply_keystream
    );
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    kernel!(
        Neon,
        super::neon::MIN_LEN.bytes() - 1,
        "neon 2x4-wide",
        super::neon::apply_keystream
    );

    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(3));
    let c = ChaCha20::new(&straumr_base::wipe::Zeroizing::new(key));
    // Finishes `w[done..]` block by block from counter `ctr`.
    let scalar = |w: &mut [u8], done: usize, mut ctr: BlockCounter| {
        for block in w[done..].chunks_mut(64) {
            for (b, k) in block.iter_mut().zip(c.block(Nonce96(nonce), ctr)) {
                *b ^= k;
            }
            ctr = ctr.advance(1);
        }
    };
    for len in (0usize..=1100).chain([1500, 2047, 4096 + 7, 16384 + 5, 65536 + 33]) {
        for &ctr in &[
            1u32,
            2,
            100,
            u32::MAX - 20,
            u32::MAX - 16,
            u32::MAX - 15,
            u32::MAX - 3,
        ] {
            let ctr = BlockCounter(u64::from(ctr));
            // Skip combinations that would legitimately overflow the counter.
            if len as u64 > capacity(ctr) {
                continue;
            }
            let base: Vec<u8> = (0..len).map(|i| (i * 31 + 9) as u8).collect();
            let mut want = base.clone();
            scalar(&mut want, 0, ctr);
            for (name, max_tail, kernel) in &kernels {
                let mut w = base.clone();
                let (done, next) = kernel(&c.key, Nonce96(nonce), ctr, &mut w);
                if len <= *max_tail {
                    assert_eq!(done, 0, "{name} entered below threshold");
                }
                assert!(len - done <= *max_tail, "{name} tail len={len} done={done}");
                assert_eq!(next, ctr.advance(done.div_ceil(64) as u32), "{name} ctr");
                scalar(&mut w, done, next);
                assert_eq!(w, want, "{name} len={len} ctr={ctr:?}");
            }
        }
    }
}

/// The dispatched cipher against the scalar blocks at every capability
/// level, over lengths either side of every kernel's threshold and pass.
#[test]
fn dispatch_matches_scalar_at_every_level() {
    let ran = crate::cpu::levels::at_every_level("chacha20", || {
        rfc8439_encryption();
        ietf_matches_libsodium();
        let c = ChaCha20::new(&straumr_base::wipe::Zeroizing::new([7; 32]));
        let nonce = [9; 12];
        for len in [
            0, 63, 64, 65, 128, 129, 192, 256, 257, 511, 512, 513, 640, 1023, 1024, 1089, 4133,
        ] {
            let mut want = std::vec![0x5a_u8; len];
            let mut got = want.clone();
            for (i, block) in want.chunks_mut(64).enumerate() {
                for (b, k) in block
                    .iter_mut()
                    .zip(c.block(Nonce96(nonce), BlockCounter(u64::from(3 + i as u32))))
                {
                    *b ^= k;
                }
            }
            c.apply_keystream(Nonce96(nonce), BlockCounter(3), &mut got);
            assert_eq!(got, want, "len={len}");
        }
    });
    #[cfg(target_arch = "x86_64")]
    ran.expect(
        crate::cpu::levels::Level::WESTMERE,
        crate::cpu::levels::Kernel::CHACHA_XMM_APPLY_SSSE3,
    )
    .expect(
        crate::cpu::levels::Level::SANDYBRIDGE,
        crate::cpu::levels::Kernel::CHACHA_XMM_APPLY_AVX,
    )
    .expect(
        crate::cpu::levels::Level::HASWELL,
        crate::cpu::levels::Kernel::CHACHA_SIMD_APPLY_KEYSTREAM,
    )
    .expect(
        crate::cpu::levels::Level::AVX512F_ONLY,
        crate::cpu::levels::Kernel::CHACHA_SIMD512_APPLY_KEYSTREAM,
    );
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    ran.expect(
        crate::cpu::levels::Level::NEON_ONLY,
        crate::cpu::levels::Kernel::CHACHA_NEON_APPLY_KEYSTREAM,
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = ran;
}
