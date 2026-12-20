use crate::common::{Fields, Outcome, check, check_eq};
use straumr_tls::{
    hash::{Digest, Hmac, Sha1, Sha256, Sha384, Sha512},
    kdf::try_hkdf,
};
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
    let tag_len = group.int("tagSize") as usize / 8;
    let full = Hmac::<D>::mac(&key, &msg);
    let full = full.as_ref();
    let verified = bool::from(Hmac::<D>::new(&key).chain(&msg).verify(&tag));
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
            check(stringify!($test), |group, case| hmac_case::<$digest>(group, case));
        }
    )*};
}

hmac_tests! {
    hmac_sha1 => Sha1,
    hmac_sha256 => Sha256,
    hmac_sha384 => Sha384,
    hmac_sha512 => Sha512,
}
// ---- HKDF --------------------------------------------------------------

/// One `HkdfTest` case. `size` is the requested OKM length in bytes; the
/// `invalid` cases ask for more than `255 * HashLen`, which the fallible
/// entry point refuses.
fn hkdf_case<D: Digest>(case: &Fields) -> Outcome {
    let mut out = vec![0u8; case.int("size") as usize];
    match try_hkdf::<D>(
        &case.hex("salt"),
        &case.hex("ikm"),
        &case.hex("info"),
        &mut out,
    ) {
        Ok(()) => check_eq(&out, &case.hex("okm"), "okm"),
        Err(_) => Outcome::Rejected,
    }
}

macro_rules! hkdf_tests {
    ($($test:ident => $digest:ty),* $(,)?) => {$(
        #[test]
        fn $test() {
            check(stringify!($test), |_, case| hkdf_case::<$digest>(case));
        }
    )*};
}

hkdf_tests! {
    hkdf_sha1 => Sha1,
    hkdf_sha256 => Sha256,
    hkdf_sha384 => Sha384,
    hkdf_sha512 => Sha512,
}
