//! HMAC and the key derivations on it with the key, the message or both hidden, for keys
//! below and above a block and messages of no, one and several blocks.
use super::*;
use crate::cpu::observed::at_every_level;
use crate::kdf;
use crate::memcheck::{all_hidden, check, hidden, hide, reveal};
use alloc::{vec, vec::Vec};

fn bytes(len: usize, secret: bool) -> Vec<u8> {
    let mut bytes = vec![0x3c; len];
    if secret {
        hide(&mut bytes[..]);
    }
    bytes
}

fn macs<D: Digest>() {
    for key_len in [1, 32, 200] {
        for len in [0, 1, 55, 64, 111, 128, 1000] {
            for (key, message) in [(true, false), (false, true), (true, true)] {
                if !key && len == 0 {
                    continue;
                }
                let key = bytes(key_len, key);
                let message = bytes(len, message);
                let mac = Hmac::<D>::new(HmacKey::new(&key));
                let mut tag = mac.mac_parts(&[&message]).into_public();
                assert!(all_hidden(tag.as_ref()));
                reveal(tag.as_mut());
                assert!(
                    mac.clone()
                        .chain(&message)
                        .finalize()
                        .verify(tag.as_ref())
                        .declassify()
                );
                tag.as_mut()[0] ^= 1;
                let mac = mac.chain(&message).finalize();
                assert!(!mac.verify(tag.as_ref()).declassify());
            }
        }
    }
    let prk = kdf::hkdf_extract::<D>(kdf::Salt(b"salt"), &bytes(48, true));
    let mut okm = [0; 150];
    kdf::hkdf_expand(&prk, b"info", &mut okm).unwrap();
    assert!(all_hidden(&okm));
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn hmac_and_hkdf() {
    check("hash::memcheck::hmac_and_hkdf", || {
        at_every_level("HMAC and HKDF", || {
            macs::<Sha1>();
            macs::<Sha256>();
            macs::<Sha384>();
            macs::<Sha512>();
        })
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::SHA256_XMM_COMPRESS_BLOCKS_SSSE3,
        )
        .expect(
            crate::cpu::levels::Level::SANDYBRIDGE,
            crate::cpu::observed::Kernel::SHA512_XMM_COMPRESS_BLOCKS_AVX,
        )
        .expect(
            crate::cpu::levels::Level::HASWELL,
            crate::cpu::observed::Kernel::SHA512_X86_COMPRESS_BLOCKS_AVX2,
        );
    });
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn passwords() {
    check("hash::memcheck::passwords", || {
        at_every_level("PBKDF2", || {
            let password = bytes(20, true);
            let mut key = [0; 48];
            assert_eq!(hidden(&key), 0);
            kdf::pbkdf2::<Sha256>(
                &password,
                kdf::Salt(b"salt"),
                core::num::NonZeroU32::new(3).unwrap(),
                &mut key,
            )
            .unwrap();
            assert!(all_hidden(&key));
        });
    });
}
