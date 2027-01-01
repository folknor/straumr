use super::common::{Fields, Outcome, check_at_every_level, check_eq};
use super::files::aead as files;
use crate::cipher::{AeadTag, Aes128, Aes256, ChaCha20Poly1305, Gcm, Nonce96, VariableNonce};
use std::prelude::rust_2021::*;
/// Runs one `AeadTest` case through an AEAD given closures for encrypt /
/// decrypt. `enc` returns the tag (`None` when the mode refuses the
/// parameters); `dec` returns whether the tag verified (`None` when the
/// parameters are refused). Both work in place.
fn aead_case<E, D>(case: &Fields, mut enc: E, mut dec: D) -> Outcome
where
    E: FnMut(&[u8], &[u8], &mut [u8]) -> Option<Vec<u8>>,
    D: FnMut(&[u8], &[u8], &mut [u8], &[u8]) -> Option<bool>,
{
    let iv = case.hex("iv");
    let aad = case.hex("aad");
    let msg = case.hex("msg");
    let ct = case.hex("ct");
    let tag = case.hex("tag");

    // Decrypt first: for `invalid` cases the ciphertext/tag pair must be
    // rejected regardless of what encryption would produce.
    let mut buf = ct.clone();
    match dec(&iv, &aad, &mut buf, &tag) {
        None | Some(false) => {
            assert!(buf == ct, "refused AEAD open changed the ciphertext");
            return Outcome::Rejected;
        }
        Some(true) => {}
    }
    if buf != msg {
        return Outcome::Wrong("decrypted plaintext");
    }
    // A tag that verified on a valid case must also be what we produce.
    let mut buf = msg.clone();
    match enc(&iv, &aad, &mut buf) {
        None => Outcome::Wrong("encrypt refused a decryptable input"),
        Some(t) => {
            if buf != ct {
                Outcome::Wrong("ciphertext")
            } else {
                check_eq(&t, &tag, "tag")
            }
        }
    }
}

/// [`aead_case`] for a mode whose nonce (`N` bytes) and tag (`T` bytes) are
/// array-typed: any other nonce or tag length cannot reach the mode and maps
/// to [`Outcome::Rejected`].
fn fixed_aead<const N: usize, const T: usize, E, D>(
    case: &Fields,
    mut enc: E,
    mut dec: D,
) -> Outcome
where
    E: FnMut(&[u8; N], &[u8], &mut [u8]) -> [u8; T],
    D: FnMut(&[u8; N], &[u8], &mut [u8], &[u8; T]) -> bool,
{
    aead_case(
        case,
        |iv, aad, buf| {
            let iv: [u8; N] = iv.try_into().ok()?;
            Some(enc(&iv, aad, buf).to_vec())
        },
        |iv, aad, buf, tag| {
            let iv: [u8; N] = iv.try_into().ok()?;
            let tag: [u8; T] = tag.try_into().ok()?;
            Some(dec(&iv, aad, buf, &tag))
        },
    )
}

fn gcm_case(group: &Fields, case: &Fields) -> Outcome {
    let key = case.hex("key");
    let gcm = match key.len() {
        16 => Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(
            key.try_into().unwrap(),
        ))),
        32 => Gcm::new(Aes256::new(&straumr_base::wipe::Zeroizing::new(
            key.try_into().unwrap(),
        ))),
        _ => return Outcome::Rejected,
    };
    assert_eq!(group.int("tagSize"), 128);
    aead_case(
        case,
        |iv, aad, buf| {
            gcm.encrypt_with_variable_nonce(iv, aad, buf)
                .ok()
                .map(|t| t.0.to_vec())
        },
        |iv, aad, buf, tag| {
            let tag: [u8; 16] = tag.try_into().ok()?;
            Some(
                gcm.decrypt_with_variable_nonce(iv, aad, buf, &AeadTag(tag))
                    .is_ok(),
            )
        },
    )
}

#[test]
fn aes_gcm() {
    let ran = check_at_every_level(files::aes_gcm(), gcm_case);
    ran.expect_all(&[
        #[cfg(target_arch = "x86_64")]
        (
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::GCM_XMM_SEAL,
        ),
        #[cfg(target_arch = "x86_64")]
        (
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::observed::Kernel::GCM_XMM_OPEN,
        ),
        #[cfg(target_arch = "x86_64")]
        (
            crate::cpu::levels::Level::ALDERLAKE,
            crate::cpu::observed::Kernel::GCM_YMM_SEAL,
        ),
        #[cfg(target_arch = "x86_64")]
        (
            crate::cpu::levels::Level::ALDERLAKE,
            crate::cpu::observed::Kernel::GCM_YMM_OPEN,
        ),
        #[cfg(target_arch = "x86_64")]
        (
            crate::cpu::levels::Level::ICELAKE,
            crate::cpu::observed::Kernel::GCM_ZMM_SEAL,
        ),
        #[cfg(target_arch = "x86_64")]
        (
            crate::cpu::levels::Level::ICELAKE,
            crate::cpu::observed::Kernel::GCM_ZMM_OPEN,
        ),
    ]);
}

#[test]
fn chacha20_poly1305() {
    check_at_every_level(files::chacha20_poly1305(), |_, case| {
        let Some(key) = case.hex_array::<32>("key") else {
            return Outcome::Rejected;
        };
        let aead = ChaCha20Poly1305::new(&straumr_base::wipe::Zeroizing::new(key));
        fixed_aead::<12, 16, _, _>(
            case,
            |n, aad, buf| aead.try_encrypt(Nonce96(*n), aad, buf).unwrap().0,
            |n, aad, buf, tag| {
                aead.try_decrypt(Nonce96(*n), aad, buf, &AeadTag(*tag))
                    .is_ok()
            },
        )
    });
}
