use super::*;
use crate::cpu::observed::Kernel;
use crate::cpu::observed::at_every_level;
use crate::cpu::observed::runs::snapshot::during;
use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;

#[test]
fn every_primitive_has_a_name_of_its_own() {
    let mut names: Vec<_> = Primitive::ALL.iter().map(|p| p.name()).collect();
    assert!(names.contains(&"keccak_widest"));
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), Primitive::ALL.len());
}

/// The report does not count as a question of the code that is looked at: one that
/// only reports has chosen nothing by the CPU.
#[test]
fn a_report_is_not_a_question() {
    let before = crate::cpu::observed::questions();
    for primitive in Primitive::ALL {
        assert_ne!(primitive.selected().to_string(), "");
    }
    assert_eq!(crate::cpu::observed::questions(), before);
}

/// Holds `primitive` to what `work` enters. Of `entries`, one for each instruction set
/// that the operation has a kernel for, the one of the selection has to run and no
/// other, nor any of `rivals`, which do the same work in another way. Without one, an
/// AEAD has to say that it takes two passes and anything else that it is portable.
fn check(primitive: Primitive, (entries, rivals): (&[Kernel], &[Kernel]), work: impl FnOnce()) {
    let isas: Vec<_> = entries.iter().map(|k| k.isa).collect();
    assert!(
        isas.iter()
            .enumerate()
            .all(|(i, isa)| !isas[..i].contains(isa)),
        "{primitive}: an instruction set does not say which entry is meant"
    );
    let selected = primitive.selected();
    let expected: Vec<_> = match selected {
        Selection::Portable | Selection::TwoPass => {
            let without = match primitive {
                Primitive::Gcm | Primitive::ChaCha20Poly1305 => Selection::TwoPass,
                _ => Selection::Portable,
            };
            assert_eq!(selected, without, "{primitive}");
            Vec::new()
        }
        Selection::Kernel(isa) => {
            let entry = entries.iter().find(|k| k.isa == isa);
            alloc::vec![*entry.unwrap_or_else(|| panic!("{primitive}: no entry for {isa:?}"))]
        }
    };
    let ((), mut ran): (_, BTreeMap<_, _>) = during(work);
    ran.retain(|kernel, _| entries.contains(kernel) || rivals.contains(kernel));
    assert_eq!(
        ran.into_keys().collect::<Vec<_>>(),
        expected,
        "{primitive} runs on {selected}"
    );
}

crate::cpu::observed::kernel_suite! {
    fn the_report_names_the_kernel_that_runs => report;
    "x86_64" {
        CURVE25519_IFMA_LADDER: ICELAKE;
        CURVE25519_IFMA_MUL_BASE: ICELAKE;
        BIGNUM_IFMA_POW_PUBLIC: IFMA_WITHOUT_VL;
        BIGNUM_IFMA_LADDER: IFMA_WITHOUT_VL;
    }
}
/// What is told is what runs, for every primitive at every level. That each level gets the
/// kernel it should have is for the tests of the primitives.
fn report() -> crate::cpu::observed::Coverage {
    use crate::bignum::{BoxedMontModulus, BoxedUint, PublicExponent};
    use crate::cipher::{Aead, AeadAlgorithm, Aes128, AesKey};
    use crate::ec::X25519PrivateKey;
    use crate::hash::{Digest, Sha1, Sha256, Sha384, Sha512, Shake128, batches::fill_each};
    use straumr_base::wipe::Zeroizing;

    type Entries = (&'static [Kernel], &'static [Kernel]);
    macro_rules! entries {
        ($($arch:literal [$($entry:ident)*] not [$($rival:ident)*])*) => {{
            let here: &[Entries] = &[$(
                #[cfg(target_arch = $arch)]
                (&[$(Kernel::$entry),*], &[$(Kernel::$rival),*]),
            )*];
            here.first().copied().unwrap_or_default()
        }};
    }

    fn update<D: Digest>(blocks: usize) -> impl FnOnce() {
        let (mut state, data) = (D::new(), alloc::vec![7; blocks * D::BLOCK_LEN]);
        move || state.update(&data)
    }

    let seal = |algorithm: AeadAlgorithm, len: usize| {
        let key = algorithm
            .import_key(&[1; 32][..algorithm.key_len()])
            .unwrap();
        move || {
            Aead::new(&key)
                .seal_with_nonce(
                    crate::cipher::SealNonce([2; 12]),
                    b"header",
                    &mut alloc::vec![3; len],
                )
                .unwrap();
        }
    };

    at_every_level("the report", || {
        for &primitive in Primitive::ALL {
            match primitive {
                Primitive::Aes => {
                    let key = AesKey::from(Aes128::new(&Zeroizing::new([7; 16])));
                    let entries = entries!(
                        "x86_64" [AES_ENCRYPT_BLOCK] not [AES_ENCRYPT_BLOCKS AES_DECRYPT_BLOCK]
                        "aarch64" [AES_ENCRYPT_BLOCK] not [AES_ENCRYPT_BLOCKS AES_DECRYPT_BLOCK]
                    );
                    check(primitive, entries, || key.encrypt_block(&mut [3; 16]));
                }
                Primitive::Gcm => {
                    let entries = entries!(
                        "x86_64" [GCM_XMM_SEAL GCM_YMM_SEAL GCM_ZMM_SEAL]
                            not [GCM_XMM_OPEN GCM_YMM_OPEN GCM_ZMM_OPEN]
                        "aarch64" [FUSED_ARM_CTR_GHASH_FUSED] not []
                    );
                    check(primitive, entries, seal(AeadAlgorithm::Aes128Gcm, 4096));
                }
                // The halves of a message too short for the kernel of both.
                Primitive::ChaCha20 => {
                    let entries = entries!(
                        "x86_64" [
                            CHACHA_XMM_APPLY_SSSE3 CHACHA_XMM_APPLY_AVX
                            CHACHA_SIMD_APPLY_KEYSTREAM CHACHA_SIMD512_APPLY_KEYSTREAM
                        ] not [CHACHA20POLY1305_STITCHED_LOOP]
                        "aarch64" [CHACHA_NEON_APPLY_KEYSTREAM] not []
                    );
                    check(
                        primitive,
                        entries,
                        seal(AeadAlgorithm::ChaCha20Poly1305, 1023),
                    );
                }
                Primitive::Poly1305 => {
                    let entries = entries!(
                        "x86_64" [POLY_SIMD_BLOCKS POLY_IFMA_BLOCKS]
                            not [CHACHA20POLY1305_STITCHED_LOOP]
                    );
                    check(
                        primitive,
                        entries,
                        seal(AeadAlgorithm::ChaCha20Poly1305, 1023),
                    );
                }
                Primitive::ChaCha20Poly1305 => {
                    let entries = entries!("x86_64" [CHACHA20POLY1305_STITCHED_LOOP] not []);
                    check(
                        primitive,
                        entries,
                        seal(AeadAlgorithm::ChaCha20Poly1305, 1024),
                    );
                }
                Primitive::Sha1 => {
                    let entries = entries!(
                        "x86_64" [COMPRESS_SHA1_BLOCKS] not []
                        "aarch64" [COMPRESS_SHA1_BLOCKS] not []
                    );
                    check(primitive, entries, update::<Sha1>(4));
                }
                Primitive::Sha256 => {
                    let entries = entries!(
                        "x86_64" [
                            SHA256_XMM_COMPRESS_BLOCKS_SSSE3 SHA256_XMM_COMPRESS_BLOCKS_AVX
                            COMPRESS256_BLOCKS
                        ] not []
                        "aarch64" [COMPRESS256_BLOCKS] not []
                    );
                    check(primitive, entries, update::<Sha256>(4));
                }
                Primitive::Sha512 | Primitive::Sha512OneBlock => {
                    let entries = entries!(
                        "x86_64" [
                            SHA512_XMM_COMPRESS_BLOCKS_AVX SHA512_X86_COMPRESS_BLOCKS_AVX2
                            SHA512_X86_COMPRESS_BLOCKS_AVX512
                        ] not []
                        "aarch64" [SHA512_ARM_COMPRESS512_BLOCKS] not []
                    );
                    let blocks = if primitive == Primitive::Sha512 { 4 } else { 1 };
                    check(primitive, entries, update::<Sha512>(blocks));
                    check(primitive, entries, update::<Sha384>(blocks));
                }
                Primitive::KeccakWidest => {
                    let entries = entries!(
                        "x86_64" [KECCAK_BATCH_AVX2_KECCAK_P_X4 KECCAK_BATCH_AVX512_KECCAK_P_X8]
                            not []
                    );
                    check(primitive, entries, || {
                        let mut outs = [[0; 8]; 8];
                        fill_each::<Shake128, 34, 168>(
                            |_, message| message.fill(5),
                            outs.iter_mut().map(|out| &mut out[..]),
                        );
                    });
                }
                Primitive::Montgomery => {
                    let modulus = BoxedUint::from_slice(&[u64::MAX; 16]);
                    let modulus = BoxedMontModulus::new(&modulus);
                    let (base, exponent) = (BoxedUint::from_u64(3), BoxedUint::from_u64(65537));
                    let public = entries!(
                        "x86_64" [BIGNUM_IFMA_POW_PUBLIC] not [BIGNUM_IFMA_LADDER]
                    );
                    check(primitive, public, || {
                        modulus.pow_public(&base, PublicExponent(&exponent));
                    });
                    let secret = entries!(
                        "x86_64" [BIGNUM_IFMA_LADDER] not [BIGNUM_IFMA_POW_PUBLIC]
                    );
                    let exponent = exponent.into_secret();
                    check(primitive, secret, || {
                        modulus.pow(&base, &exponent);
                    });
                }
                Primitive::X25519 => {
                    let pair = entries!(
                        "x86_64" [CURVE25519_IFMA_MUL_BASE] not [CURVE25519_IFMA_LADDER]
                    );
                    let key = X25519PrivateKey::from_bytes(&[7; 32]);
                    check(primitive, pair, || {
                        key.public_key();
                    });
                    let peer = X25519PrivateKey::from_bytes(&[9; 32]).public_key();
                    let agreement = entries!(
                        "x86_64" [CURVE25519_IFMA_LADDER] not [CURVE25519_IFMA_MUL_BASE]
                    );
                    check(primitive, agreement, || {
                        key.diffie_hellman(&peer).unwrap();
                    });
                }
            }
        }
    })
}

// Only test entries, invoked directly with their instruction tokens.
#[cfg(target_arch = "x86_64")]
impl crate::cpu::observed::Expected {
    pub(crate) const BIGNUM_IFMA_NORMALIZED: () = ();
}
