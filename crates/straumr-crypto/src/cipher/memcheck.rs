//! The record ciphers with the key and the plaintext hidden. Whether a tag was right is
//! released, and nothing about the plaintext.
use super::*;
use crate::cpu::observed::at_every_level;
use crate::memcheck::{all_hidden, check, hidden, hide, reveal};
use alloc::vec;

/// No bytes, a few, and enough for the stitched and the wide kernels with a tail.
const LENGTHS: [usize; 8] = [0, 1, 16, 100, 256, 1024 + 33, 2048, 4096 + 17];

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn authenticated() {
    check("cipher::memcheck::authenticated", || {
        let nonce = Nonce96([9; 12]);
        at_every_level("AEAD", || {
            for algorithm in [
                AeadAlgorithm::Aes128Gcm,
                AeadAlgorithm::Aes256Gcm,
                AeadAlgorithm::ChaCha20Poly1305,
            ] {
                let key = algorithm
                    .derive_key(|bytes| {
                        bytes.fill(0x42);
                        hide(bytes);
                        Ok::<_, core::convert::Infallible>(())
                    })
                    .unwrap();
                let aead = Aead::new(&key);
                for len in LENGTHS {
                    let mut sealed = vec![7; len];
                    hide(&mut sealed[..]);
                    let mut tag = aead.seal(nonce, b"header", &mut sealed).unwrap();
                    assert_eq!(hidden(&sealed), len);
                    assert!(all_hidden(&tag.0));
                    // Both go to the peer.
                    reveal(&mut sealed[..]);
                    reveal(&mut tag);

                    let mut opened = sealed.clone();
                    aead.open(nonce, b"header", &mut opened, &tag).unwrap();
                    assert_eq!(hidden(&opened), len, "{algorithm:?} {len}");
                    reveal(&mut opened[..]);
                    assert!(opened.iter().all(|&byte| byte == 7));

                    tag.0[15] ^= 1;
                    let mut refused = sealed.clone();
                    let answer = aead.open(nonce, b"header", &mut refused, &tag);
                    assert_eq!(answer, Err(AeadError::TagMismatch));
                    reveal(&mut refused[..]);
                    assert_eq!(refused, sealed, "{algorithm:?} {len}");
                }
            }
        })
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::GCM_XMM_SEAL,
        )
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::GCM_XMM_OPEN,
        )
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::AES_ENCRYPT_BLOCKS,
        )
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::CHACHA_XMM_APPLY_SSSE3,
        )
        .expect(
            crate::cpu::levels::Level::SANDYBRIDGE,
            crate::cpu::observed::Kernel::CHACHA_XMM_APPLY_AVX,
        )
        .expect(
            crate::cpu::levels::Level::HASWELL,
            crate::cpu::observed::Kernel::CHACHA_SIMD_APPLY_KEYSTREAM,
        )
        .expect(
            crate::cpu::levels::Level::HASWELL,
            crate::cpu::observed::Kernel::POLY_SIMD_BLOCKS,
        );
    });
}

/// CBC, and the padding that `ct` strips from what it decrypts.
#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn chained_blocks() {
    check("cipher::memcheck::chained_blocks", || {
        at_every_level("CBC", || {
            let mut key = straumr_base::wipe::Zeroizing::new([0x42; 32]);
            hide(&mut key[..]);
            let cbc = || Cbc::new(Aes256::new(&key), &[9; 16]);
            for (len, pad) in [(16, 16), (48, 1), (400, 7), (400, 0), (400, 17)] {
                let mut data = vec![pad; len];
                hide(&mut data[..]);
                cbc().encrypt(&mut data).unwrap();
                assert!(all_hidden(&data));
                reveal(&mut data[..]);
                cbc().decrypt(&mut data).unwrap();
                assert!(all_hidden(&data));
                let end = (1..=16).contains(&pad).then(|| len - usize::from(pad));
                assert_eq!(crate::cipher::pkcs7_unpad(&data), end);
            }
        })
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::AES_ENCRYPT_BLOCK,
        )
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::AES_DECRYPT_BLOCKS,
        );
    });
}
