use crate::common::{Fields, Outcome, check, check_eq};
use straumr_tls::cipher::{Aes128, Aes192, Aes256, BlockCipher, ChaCha20Poly1305, Gcm};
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
        None => return Outcome::Rejected,
        Some(false) => return Outcome::Rejected,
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

/// Keys a block cipher chosen by the case's key length and hands it to
/// `$f(cipher, group, case)`; a key length none of the listed constructors
/// take is [`Outcome::Rejected`].
macro_rules! keyed {
    ($group:expr, $case:expr, $f:ident; $($len:literal => $ty:ty),+ $(,)?) => {{
        let key: Vec<u8> = $case.hex("key");
        match key.len() {
            $($len => $f(<$ty>::new(&key.try_into().unwrap()), $group, $case),)+
            _ => Outcome::Rejected,
        }
    }};
}

fn gcm_with<C: BlockCipher>(cipher: C, group: &Fields, case: &Fields) -> Outcome {
    let gcm = Gcm::new(cipher);
    let tag_len = group.int("tagSize") as usize / 8;
    if tag_len == 16 {
        return aead_case(
            case,
            |iv, aad, buf| gcm.try_encrypt(iv, aad, buf).ok().map(|t| t.to_vec()),
            |iv, aad, buf, tag| {
                let tag: [u8; 16] = tag.try_into().ok()?;
                Some(gcm.try_decrypt(iv, aad, buf, &tag).is_ok())
            },
        );
    }
    // Truncated-tag groups go through the `*_truncated` entry points, which
    // take 4..=16-byte tags and report any other length.
    aead_case(
        case,
        |iv, aad, buf| {
            let mut tag = vec![0u8; tag_len];
            gcm.try_encrypt_truncated(iv, aad, buf, &mut tag)
                .ok()
                .map(|()| tag)
        },
        |iv, aad, buf, tag| match gcm.try_decrypt_truncated(iv, aad, buf, tag) {
            Ok(()) => Some(true),
            Err(straumr_tls::cipher::AeadError::TagMismatch) => Some(false),
            Err(_) => None,
        },
    )
}

#[test]
fn aes_gcm() {
    check(
        "aes_gcm",
        |group, case| keyed!(group, case, gcm_with; 16 => Aes128, 24 => Aes192, 32 => Aes256),
    );
}

#[test]
fn chacha20_poly1305() {
    check("chacha20_poly1305", |_, case| {
        let Some(key) = case.hex_array::<32>("key") else {
            return Outcome::Rejected;
        };
        let aead = ChaCha20Poly1305::new(&key);
        fixed_aead::<12, 16, _, _>(
            case,
            |n, aad, buf| aead.encrypt(n, aad, buf),
            |n, aad, buf, tag| aead.decrypt(n, aad, buf, tag).is_ok(),
        )
    });
}
