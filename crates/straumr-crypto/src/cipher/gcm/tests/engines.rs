use super::*;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::cipher::gcm::ghash::{load_block, soft::bitwise as gf_mul};
// Only the x86 wide-kernel tests name it unqualified.
#[cfg(target_arch = "x86_64")]
use crate::cipher::Aes256;
/// Independent serial-software GHASH reference: `X = 0`, then fold each
/// 16-byte (zero-padded) block of `aad`, then each block of `ct`, then the
/// length block. Each step uses a single software `gf_mul` by `h`,
/// independent of how the hardware groups blocks.
///
/// Gated like its only caller below: without the carryless-multiply
/// backend there is no aggregated path to cross-check.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn ghash_serial_ref(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let mut x = 0u128;
    for chunk in aad.chunks(16) {
        x = gf_mul(x ^ load_block(chunk), h);
    }
    for chunk in ct.chunks(16) {
        x = gf_mul(x ^ load_block(chunk), h);
    }
    let len_block = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
    gf_mul(x ^ len_block, h)
}

/// Compare the tag from `Gcm::try_encrypt` on hardware with serial GHASH.
/// Vary both lengths to cover partial groups and the transition from
/// associated data to ciphertext.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn aggregated_ghash_matches_serial_reference() {
    use std::vec::Vec;
    let key = from_hex::<16>("feffe9928665731c6d6a8f9467308308");
    let g = Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)));
    if !g.engine.reported("ghash vs serial reference") {
        return;
    }
    // H = E_K(0¹²⁸) and J0 for a 12-byte nonce, reconstructed as the code does.
    let mut h = [0u8; 16];
    AesKey::from(Aes128::new(&straumr_base::wipe::Zeroizing::new(key))).encrypt_block(&mut h);
    let h = u128::from_be_bytes(h);
    let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(&nonce);
    j0[15] = 1;
    let mut ej0 = j0;
    AesKey::from(Aes128::new(&straumr_base::wipe::Zeroizing::new(key))).encrypt_block(&mut ej0);
    let ej0 = u128::from_be_bytes(ej0);

    // msg lengths 0..=200 span 0..12+ blocks → every group/remainder residue
    // and several full groups; AAD lengths probe the AAD→CT handoff.
    for &aad_len in &[0usize, 1, 16, 17, 31, 48, 63] {
        let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8).wrapping_mul(31)).collect();
        for msg_len in 0..=200usize {
            let mut buf: Vec<u8> = (0..msg_len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(13))
                .collect();
            let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
            // buf now holds the ciphertext GHASH actually ran over.
            let expected = (ej0 ^ ghash_serial_ref(h, &aad, &buf)).to_be_bytes();
            assert_eq!(
                tag.0, expected,
                "tag mismatch at aad_len={aad_len} msg_len={msg_len}"
            );
        }
    }
}

/// Differential guard for the fused (stitched AES-CTR ⊕ GHASH) bulk path:
/// on hardware with AES-NI + PCLMULQDQ the default context takes the fused
/// path, while a context built on the software AES backend takes the generic two-pass path. Ciphertext and tag
/// must be byte-identical across a length sweep covering every block,
/// 4-block, 8-block-group and partial-block residue, with several AAD
/// lengths, for encrypt AND decrypt - including tag rejection leaving the
/// buffer untouched (the fused decrypt must restore the ciphertext).
/// Without the hardware features both sides take the generic path and the
/// test still holds trivially.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
pub(super) fn fused_matches_two_pass() {
    use std::vec::Vec;
    let key128 = from_hex::<16>("feffe9928665731c6d6a8f9467308308");
    let key256 = from_hex::<32>("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let fused128 = Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key128)));
    let plain128 = Gcm::new(Aes128::new_software(&straumr_base::wipe::Zeroizing::new(
        key128,
    )));
    let fused256 = Gcm::new(crate::cipher::Aes256::new(
        &straumr_base::wipe::Zeroizing::new(key256),
    ));
    let plain256 = Gcm::new(crate::cipher::Aes256::new_software(
        &straumr_base::wipe::Zeroizing::new(key256),
    ));
    let nonce = from_hex::<12>("cafebabefacedbaddecaf888");

    let mut lens: Vec<usize> = (0..=300).collect();
    lens.extend([511, 512, 513, 1023, 1024, 1025, 4096, 8191]);
    let window = 16 * crate::tuning::GCTR_BLOCKS.count();
    lens.extend([window - 1, window, window + 1, 2 * window + 7]);

    fn check(fused: &Gcm, plain: &Gcm, nonce: &[u8; 12], aad: &[u8], len: usize) {
        use std::vec::Vec;
        let pt: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(41).wrapping_add(7))
            .collect();
        let mut a = pt.clone();
        let mut b = pt.clone();
        let ta = fused.try_encrypt(Nonce96(*nonce), aad, &mut a).unwrap();
        let tb = plain.try_encrypt(Nonce96(*nonce), aad, &mut b).unwrap();
        #[cfg(target_arch = "aarch64")]
        if matches!(len, 0 | 127 | 128 | 129) {
            let mut partial = pt.clone();
            let ctr = Gcm::j0_96(Nonce96(*nonce)).payload();
            let x = fused.engine.padded_field(Accumulator::default(), aad);
            let (_, progress) = fused.engine.bulk(ctr, x, &mut partial, Seal);
            let done = len - progress.tail.len();
            let whole = if fused.engine.accelerated() {
                len / 128 * 128
            } else {
                0
            };
            assert_eq!(done, whole);
            assert_eq!(partial[..done], b[..done]);
            assert_eq!(partial[done..], pt[done..]);
        }
        assert_eq!(a, b, "ciphertext len={len} aad={}", aad.len());
        assert_eq!(ta.0, tb.0, "tag len={len} aad={}", aad.len());

        // Fused decrypt round-trips.
        fused
            .try_decrypt(Nonce96(*nonce), aad, &mut a, &ta)
            .unwrap();
        assert_eq!(a, pt, "roundtrip len={len} aad={}", aad.len());

        // Rejection restores the ciphertext byte-for-byte.
        let ct = b.clone();
        let mut bad = ta;
        bad.0[15] ^= 1;
        assert_eq!(
            fused.try_decrypt(Nonce96(*nonce), aad, &mut b, &bad),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(b, ct, "restore on mismatch len={len} aad={}", aad.len());
    }

    for &aad_len in &[0usize, 5, 16, 37] {
        let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8) ^ 0xa5).collect();
        for &len in &lens {
            check(&fused128, &plain128, &nonce, &aad, len);
        }
        // AES-256 exercises the 14-round schedule in the fused kernel.
        for &len in &[0usize, 96, 127, 128, 129, 1024, 4096] {
            check(&fused256, &plain256, &nonce, &aad, len);
        }
    }
}

#[cfg(target_arch = "x86_64")]
use crate::cipher::wide_x86::{Stream, Tier};

/// A panic while the bulk of an open is plaintext that nothing vouches for
/// puts the ciphertext back, through the kernels that the engine has.
#[test]
fn an_unwinding_open_restores_its_bulk() {
    let ran = crate::cpu::observed::at_every_level("gcm unwinding", || {
        let gcm = gcm128("feffe9928665731c6d6a8f9467308308");
        let blocks = if gcm.engine.accelerated() { 8 } else { 0 };
        let ciphertext: [u8; 129] = core::array::from_fn(|i| i as u8);
        let counter = Gcm::j0_96(Nonce96([5; 12])).payload();
        let mut buffer = ciphertext;
        let reached = core::cell::Cell::new(false);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let restore = |bulk: &mut [u8]| gcm.engine.gctr(counter, bulk);
            let start = Accumulator::default();
            let (_, progress) = gcm.engine.bulk(counter, start, &mut buffer, Open(restore));
            assert_eq!(progress.tail.len(), 129 - 16 * blocks);
            assert_eq!(progress.next.0, counter.advance(blocks).0);
            reached.set(true);
            panic!("between the kernel and the verdict");
        }));
        assert!(unwound.is_err() && reached.get());
        assert_eq!(buffer, ciphertext);
    });
    ran.expect_all(&[
        #[cfg(target_arch = "x86_64")]
        (
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::GCM_XMM_OPEN,
        ),
        #[cfg(target_arch = "aarch64")]
        (
            crate::cpu::levels::Level::ARMV8_CRYPTO,
            crate::cpu::observed::Kernel::FUSED_ARM_CTR_GHASH_FUSED,
        ),
    ]);
}

/// The stitched GCM kernel of every tier against a from-scratch
/// reference (AES on each `inc32` counter, serial software GHASH of the
/// ciphertext), with the counter's low 32 bits starting just below the
/// wrap so it rolls over inside groups, tails and single blocks. The
/// lengths lie around those where a kernel goes from one of its loops to
/// another: a vector, a group, the lag of sealing and the first groups
/// beyond it, each alone, with a vector and with single blocks left.
#[cfg(target_arch = "x86_64")]
#[test]
fn wide_gcm_kernel_counter_wrap() {
    use crate::cipher::gcm::ghash::clmul_x86;
    use crate::cipher::wide_x86::G;
    // `aes` is hardware-backed (for its schedule); its single-block path
    // is checked against the portable AES elsewhere.
    fn run(aes: &AesKey, t: Tier) {
        let mut hb = [0u8; 16];
        aes.encrypt_block(&mut hb);
        let h = u128::from_be_bytes(hb);
        let table = clmul_x86::ghash_table(t.xmm(), h);
        let lanes = match t {
            Tier::Xmm(_) => 1,
            Tier::Ymm(_) => 2,
            Tier::Zmm(_) => 4,
        };
        let mut counts = std::vec![0, 1, 2, 3, lanes, lanes + 1, 300];
        for group in (1..=5).map(|groups| groups * G * lanes) {
            counts.extend([
                group - 1,
                group,
                group + 1,
                group + lanes,
                group + lanes + 1,
            ]);
        }
        for &lo in &[0xffff_ffffu32, 0xffff_fffe, 0xffff_fff0, 0xffff_ff00, 7] {
            let ctr = 0x1111_2222_3333_4444_5555_6666_0000_0000u128 | lo as u128;
            for &n in &counts {
                for encrypt in [true, false] {
                    let mut buf = std::vec![0u8; 16 * n];
                    Stream::seeded(n as u64 ^ lo as u64).fill(&mut buf);
                    let input = buf.clone();
                    let mut want = input.clone();
                    for (i, blk) in want.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                        let c = (ctr & !0xffff_ffff) | (lo.wrapping_add(i as u32) as u128);
                        let mut ks = c.to_be_bytes();
                        aes.encrypt_block(&mut ks);
                        blk.iter_mut().zip(ks).for_each(|(b, k)| *b ^= k);
                    }
                    let ct = if encrypt { &want } else { &input };
                    let x0 = 0x5a5a_u128;
                    let want_x = ct
                        .as_chunks::<16>()
                        .0
                        .iter()
                        .fold(x0, |x, b| gf_mul(x ^ load_block(b), h));
                    macro_rules! run_kernel {
                        ($op:ty) => {
                            crate::cipher::aes::with_schedule!(aes, |rk| fused::x86::gcm_crypt::<
                                _,
                                $op,
                            >(
                                t,
                                rk,
                                super::GcmCounter(ctr),
                                &table,
                                x0,
                                buf.as_chunks_mut().0,
                            ))
                        };
                    }
                    let x = if encrypt {
                        run_kernel!(super::Seal)
                    } else {
                        run_kernel!(super::Open<()>)
                    };
                    assert_eq!(buf, want, "{t:?} lo={lo:x} n={n} enc={encrypt}");
                    assert_eq!(x, want_x, "{t:?} lo={lo:x} n={n} enc={encrypt}");
                }
            }
        }
    }
    let mut k = [0u8; 32];
    Stream::seeded(9).fill(&mut k);
    for t in Tier::all("gcm vs its two halves") {
        run(
            &AesKey::from(Aes128::new(&straumr_base::wipe::Zeroizing::new(
                k[..16].try_into().unwrap(),
            ))),
            t,
        );
        run(
            &AesKey::from(Aes256::new(&straumr_base::wipe::Zeroizing::new(k))),
            t,
        );
    }
}

#[cfg(target_arch = "x86_64")]
crate::cpu::observed::kernel_suite! {
    fn wide_gcm_tiers_match_portable => wide_tiers;
    "x86_64" {
        GCM_XMM_SEAL: WESTMERE;
        GCM_XMM_OPEN: WESTMERE;
        GCM_YMM_SEAL: ALDERLAKE;
        GCM_YMM_OPEN: ALDERLAKE;
        GCM_ZMM_SEAL: ICELAKE;
        GCM_ZMM_OPEN: ICELAKE;
        GHASH_XMM: WESTMERE;
        GHASH_YMM: ALDERLAKE;
        GHASH_ZMM: ICELAKE;
        CLMUL_X86_GHASH_TABLE: WESTMERE;
        GF_MUL_X86_GF_MUL: WESTMERE;
    }
}
#[cfg(target_arch = "x86_64")]
/// End-to-end `Gcm` under every tier (and the portable path) against a
/// fully portable context: every byte length 0..=600, large buffers,
/// AAD lengths that are not multiples of 16, non-96-bit nonces, an
/// unaligned buffer, both key sizes, and decrypt /
/// reject-and-restore.
fn wide_tiers() -> crate::cpu::observed::Coverage {
    fn run(hw: &Gcm, sw: &Gcm, name: &str) {
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let long_nonce = [0x42u8; 20];
        let mut lens: std::vec::Vec<usize> = (0..=600).collect();
        lens.extend([16 * 1024 + 5, 65536 + 16 * 3]);
        for &len in &lens {
            let aad_len = [0usize, 1, 13, 16, 31, 33, 100][len % 7];
            let mut aad = std::vec![0u8; aad_len];
            Stream::seeded(aad_len as u64 + 1000).fill(&mut aad);
            let n: &[u8] = if len % 5 == 4 { &long_nonce } else { &nonce };
            let mut buf = std::vec![0u8; len + 7];
            Stream::seeded(len as u64).fill(&mut buf);
            let pt = buf[7..].to_vec();
            let mut want = pt.clone();
            let want_tag = sw.encrypt_with_variable_nonce(n, &aad, &mut want).unwrap();
            let tag = hw
                .encrypt_with_variable_nonce(n, &aad, &mut buf[7..])
                .unwrap();
            assert_eq!(&buf[7..], &want[..], "{name} ct len={len} aad={aad_len}");
            assert_eq!(tag.0, want_tag.0, "{name} tag len={len} aad={aad_len}");
            let mut bad = tag;
            bad.0[0] ^= 0x80;
            assert!(
                hw.decrypt_with_variable_nonce(n, &aad, &mut buf[7..], &bad)
                    .is_err()
            );
            assert_eq!(&buf[7..], &want[..], "{name} restore len={len}");
            hw.decrypt_with_variable_nonce(n, &aad, &mut buf[7..], &tag)
                .unwrap();
            assert_eq!(&buf[7..], &pt[..], "{name} pt len={len} aad={aad_len}");
        }
    }
    let mut k = [0u8; 32];
    Stream::seeded(11).fill(&mut k);
    let k16: [u8; 16] = k[..16].try_into().unwrap();
    // The reference is portable end to end (software AES and GHASH).
    let s128 = Gcm::new(Aes128::new_software(&straumr_base::wipe::Zeroizing::new(
        k16,
    )));
    let s256 = Gcm::new(Aes256::new_software(&straumr_base::wipe::Zeroizing::new(k)));
    crate::cpu::observed::at_every_level("gcm", || {
        run(
            &Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(k16))),
            &s128,
            "AES-128",
        );
        run(
            &Gcm::new(Aes256::new(&straumr_base::wipe::Zeroizing::new(k))),
            &s256,
            "AES-256",
        );
    })
}
