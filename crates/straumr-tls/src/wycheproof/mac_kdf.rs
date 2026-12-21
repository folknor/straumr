use super::common::{Fields, Outcome, check, check_at_every_level, check_eq, load, run};
use crate::{
    cipher::{Aes128, Aes256, AesKey, Cbc},
    hash::{Digest, Hmac, Sha1, Sha3_256, Sha3_512, Sha256, Sha384, Sha512},
    kdf::{hkdf_extract, pbkdf2, try_hkdf_expand},
};
use std::prelude::rust_2021::*;
// ---- HMAC --------------------------------------------------------------

/// One `MacTest` case for HMAC-`D`. The group's `tagSize` may be shorter
/// than the digest, in which case the tag is a prefix of the full MAC. The
/// crate's constant-time [`Hmac::verify`] is length-strict (it never accepts
/// a truncated tag), so it is cross-checked rather than used as the outcome:
/// it must agree with the prefix compare on full-length tags and reject
/// every truncated one.
fn hmac_case<D: Digest>(group: &Fields, case: &Fields) -> Outcome {
    let key = case.hex("key");
    let msg = case.hex("msg");
    let tag = case.hex("tag");
    let tag_len = usize::try_from(group.int("tagSize")).unwrap() / 8;
    let full = Hmac::<D>::mac(crate::hash::HmacKey::new(&key), &msg);
    let full = full.as_ref();
    let verified = Hmac::<D>::new(crate::hash::HmacKey::new(&key))
        .chain(&msg)
        .verify(&tag)
        .declassify();
    if tag.len() != tag_len || tag.len() > full.len() {
        assert!(
            !verified,
            "tcId {}: verify accepted a bad-length tag",
            case.tc_id()
        );
        return Outcome::Rejected;
    }
    let matches = full[..tag.len()] == tag[..];
    assert_eq!(
        verified,
        matches && tag.len() == full.len(),
        "tcId {}: Hmac::verify disagrees with the prefix compare",
        case.tc_id()
    );
    if matches {
        Outcome::Accepted
    } else {
        Outcome::Rejected
    }
}

macro_rules! hmac_tests {
    ($($test:ident => $digest:ty),* $(,)?) => {$(
        #[test]
        fn $test() {
            check_at_every_level(stringify!($test), |group, case| hmac_case::<$digest>(group, case));
        }
    )*};
}

hmac_tests! {
    hmac_sha1 => Sha1,
    hmac_sha256 => Sha256,
    hmac_sha384 => Sha384,
    hmac_sha512 => Sha512,
    hmac_sha3_256 => Sha3_256,
    hmac_sha3_512 => Sha3_512,

}
// ---- HKDF --------------------------------------------------------------

/// One `HkdfTest` case. `size` is the requested OKM length in bytes; the
/// `invalid` cases ask for more than `255 * HashLen`, which the fallible
/// entry point refuses.
fn hkdf_case<D: Digest>(case: &Fields) -> Outcome {
    let mut out = vec![0u8; usize::try_from(case.int("size")).unwrap()];
    let prk = hkdf_extract::<D>(&case.hex("salt"), &case.hex("ikm"));
    match try_hkdf_expand::<D>(&prk, &case.hex("info"), &mut out) {
        Ok(()) => check_eq(&out, &case.hex("okm"), "okm"),
        Err(_) => Outcome::Rejected,
    }
}

macro_rules! hkdf_tests {
    ($($test:ident => $digest:ty),* $(,)?) => {$(
        #[test]
        fn $test() {
            check_at_every_level(stringify!($test), |_, case| hkdf_case::<$digest>(case));
        }
    )*};
}

hkdf_tests! {
    hkdf_sha1 => Sha1,
    hkdf_sha256 => Sha256,
    hkdf_sha384 => Sha384,
    hkdf_sha512 => Sha512,
}

/// One `PbkdfTest` case.
fn pbkdf2_case<D: Digest>(case: &Fields) -> Outcome {
    let iterations = case.int("iterationCount");

    let Ok(iterations) = u32::try_from(iterations) else {
        return Outcome::Rejected;
    };
    let mut out = vec![0u8; usize::try_from(case.int("dkLen")).unwrap()];
    match pbkdf2::<D>(
        &case.hex("password"),
        &case.hex("salt"),
        iterations,
        &mut out,
    ) {
        Ok(()) => check_eq(&out, &case.hex("dk"), "dk"),
        Err(_) => Outcome::Rejected,
    }
}

#[test]
fn pbkdf2_hmacsha1() {
    pbkdf2_hmacsha1_cases(false);
}

#[test]
fn pbkdf2_hmacsha1_large_iteration_count() {
    pbkdf2_hmacsha1_cases(true);
}

fn pbkdf2_hmacsha1_cases(large: bool) {
    // The RFC 6070 long chain is one serial case. Run it separately so
    // the remaining cases can finish independently.
    let file = load("pbkdf2_hmacsha1").select(|case| case.has_flag("LargeIterationCount") == large);
    run(&file, |_, case| pbkdf2_case::<Sha1>(case));
}

macro_rules! pbkdf2_tests {
    ($($test:ident => $digest:ty),* $(,)?) => {$(
        #[test]
        fn $test() {
            check(stringify!($test), |_, case| pbkdf2_case::<$digest>(case));
        }
    )*};
}

pbkdf2_tests! {
    pbkdf2_hmacsha256 => Sha256,
    pbkdf2_hmacsha384 => Sha384,
    pbkdf2_hmacsha512 => Sha512,
}

// ---- PBES2 -------------------------------------------------------------
//
// The `PbeTest` vectors are the bare RFC 8018 §6.2 scheme - PBKDF2-HMAC-H
// derives the AES key, AES-CBC with PKCS#7 padding encrypts `msg` under
// `iv` - not a PKCS#8 `EncryptedPrivateKeyInfo`. They are checked as that
// composition through the public `pbkdf2` + `Cbc` API in both
// directions. The crate's PKCS#8 wrapper (`der::pkcs8::pbes2::decrypt`) cannot
// accept any of them: every case uses 4096 iterations and the wrapper's
// documented floor is `Pbes2Limits::DEFAULT.min_iterations` (`Error::IterationsOutOfRange`), and it only
// speaks HMAC-SHA-256/512 with AES-256. For the two files inside its
// algorithm set, each case is additionally wrapped in DER and fed to
// `decrypt`, asserting it fails for exactly that policy reason (which also
// proves the parameters parsed correctly).

fn pkcs7_pad(msg: &[u8]) -> Vec<u8> {
    let pad = 16 - msg.len() % 16;
    let mut out = msg.to_vec();
    out.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad));
    out
}

fn pkcs7_unpad(buf: &[u8]) -> Option<&[u8]> {
    let pad = *buf.last()? as usize;
    if pad == 0
        || pad > 16
        || pad > buf.len()
        || !buf[buf.len() - pad..].iter().all(|&b| b as usize == pad)
    {
        return None;
    }
    Some(&buf[..buf.len() - pad])
}

/// One `PbeTest` case: derive an `N`-byte AES key with PBKDF2-HMAC-`D`,
/// then decrypt `ct` (must unpad to `msg`) and re-encrypt `msg` (must give
/// `ct`).
fn pbes2_case<D: Digest, const N: usize>(new: fn(&[u8; N]) -> AesKey, case: &Fields) -> Outcome {
    let Some(iv) = case.hex_array::<16>("iv") else {
        return Outcome::Rejected;
    };
    let Ok(iterations) = u32::try_from(case.int("iterationCount")) else {
        return Outcome::Rejected;
    };
    let msg = case.hex("msg");
    let ct = case.hex("ct");
    let mut key = [0u8; N];
    if pbkdf2::<D>(
        &case.hex("password"),
        &case.hex("salt"),
        iterations,
        &mut key,
    )
    .is_err()
    {
        return Outcome::Rejected;
    }
    let mut buf = ct.clone();
    if Cbc::new(new(&key), &iv).decrypt(&mut buf).is_err() {
        return Outcome::Rejected;
    }
    match pkcs7_unpad(&buf) {
        None => return Outcome::Rejected,
        Some(pt) if pt != msg => return Outcome::Wrong("plaintext"),
        Some(_) => {}
    }
    let mut buf = pkcs7_pad(&msg);
    Cbc::new(new(&key), &iv)
        .encrypt(&mut buf)
        .expect("padded to whole blocks");
    check_eq(&buf, &ct, "ciphertext")
}

/// Wraps a case in an `EncryptedPrivateKeyInfo` with the given PBKDF2 PRF
/// OID and `aes256-CBC-PAD`, and checks `der::pkcs8::pbes2::decrypt` applies its
/// iteration-count floor (or, should a vector ever clear it, decrypts).
///
/// The OIDs here (PBKDF2, aes256-CBC-PAD, PBES2 and the PRFs passed in) are
/// spelled out on purpose rather than taken from `der::pkcs8::pbes2`: an oracle
/// that read the decoder's own constants would agree with a wrong one.
fn pbes2_pkcs8_check(prf_oid: &[u64], case: &Fields) {
    use crate::der::pkcs8::pbes2::{self, Error};
    use crate::der::{encode_integer, encode_null, encode_octet_string, encode_sequence, oid_tlv};
    let iterations = case.int("iterationCount");
    let prf = encode_sequence(&[oid_tlv(prf_oid), encode_null()].concat());
    let pbkdf2_params = encode_sequence(
        &[
            encode_octet_string(&case.hex("salt")),
            encode_integer(&iterations.to_be_bytes()),
            prf,
        ]
        .concat(),
    );
    let kdf = encode_sequence(&[oid_tlv(&[1, 2, 840, 113549, 1, 5, 12]), pbkdf2_params].concat());
    let cipher = encode_sequence(
        &[
            oid_tlv(&[2, 16, 840, 1, 101, 3, 4, 1, 42]),
            encode_octet_string(&case.hex("iv")),
        ]
        .concat(),
    );
    let algid = encode_sequence(
        &[
            oid_tlv(&[1, 2, 840, 113549, 1, 5, 13]),
            encode_sequence(&[kdf, cipher].concat()),
        ]
        .concat(),
    );
    let blob = encode_sequence(&[algid, encode_octet_string(&case.hex("ct"))].concat());
    let limits = pbes2::Pbes2Limits::DEFAULT;
    let expected = if iterations < u64::from(limits.min_iterations) {
        Err(Error::IterationsOutOfRange {
            iterations: u32::try_from(iterations).expect("Wycheproof iteration count"),
            min: limits.min_iterations,
            max: limits.max_iterations,
        })
    } else {
        Ok(case.hex("msg"))
    };
    assert_eq!(
        pbes2::decrypt(&blob, &case.hex("password")).as_deref(),
        expected.as_ref(),
        "tcId {}: pbes2::decrypt",
        case.tc_id()
    );
}

macro_rules! pbes2_tests {
    ($($test:ident => $digest:ty, $cipher:ty, $n:literal $(, pkcs8 $prf:expr)?);* $(;)?) => {$(
        #[test]
        fn $test() {
            check(stringify!($test), |_, case| {
                $(
                    pbes2_pkcs8_check($prf, case);
                )?
                pbes2_case::<$digest, $n>(|k| <$cipher>::new(&crate::Zeroizing::new(*k)).into(), case)
            });
        }
    )*};
}

pbes2_tests! {
    pbes2_hmacsha1_aes_128 => Sha1, Aes128, 16;
    pbes2_hmacsha1_aes_256 => Sha1, Aes256, 32;
    pbes2_hmacsha256_aes_128 => Sha256, Aes128, 16;
    // hmacWithSHA256 (RFC 8018 §B.1.2)
    pbes2_hmacsha256_aes_256 => Sha256, Aes256, 32, pkcs8 &[1, 2, 840, 113549, 2, 9];
    pbes2_hmacsha384_aes_128 => Sha384, Aes128, 16;
    pbes2_hmacsha384_aes_256 => Sha384, Aes256, 32;
    pbes2_hmacsha512_aes_128 => Sha512, Aes128, 16;
    // hmacWithSHA512 (RFC 8018 §B.1.2)
    pbes2_hmacsha512_aes_256 => Sha512, Aes256, 32, pkcs8 &[1, 2, 840, 113549, 2, 11];
}

fn cbc_case(cipher: AesKey, _: &Fields, case: &Fields) -> Outcome {
    let Some(iv) = case.hex_array::<16>("iv") else {
        return Outcome::Rejected;
    };
    let msg = case.hex("msg");
    let ct = case.hex("ct");
    // Decrypt first: a bad length or bad padding must be rejected outright.
    let mut buf = ct.clone();
    if buf.is_empty() || Cbc::new(cipher.clone(), &iv).decrypt(&mut buf).is_err() {
        return Outcome::Rejected;
    }
    match pkcs7_unpad(&buf) {
        None => return Outcome::Rejected,
        Some(pt) if pt != msg => return Outcome::Wrong("decrypted plaintext"),
        Some(_) => {}
    }
    let mut buf = pkcs7_pad(&msg);
    match Cbc::new(cipher, &iv).encrypt(&mut buf) {
        Err(_) => Outcome::Wrong("encrypt refused a decryptable input"),
        Ok(()) => check_eq(&buf, &ct, "ciphertext"),
    }
}

#[test]
fn aes_cbc_pkcs5() {
    check_at_every_level("aes_cbc_pkcs5", |g, c| {
        let key = c.hex("key");
        match key.len() {
            16 => cbc_case(
                Aes128::new(&crate::Zeroizing::new(key.try_into().unwrap())).into(),
                g,
                c,
            ),
            32 => cbc_case(
                Aes256::new(&crate::Zeroizing::new(key.try_into().unwrap())).into(),
                g,
                c,
            ),
            _ => Outcome::Rejected,
        }
    });
}
