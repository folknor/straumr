//! Key agreement - ECDH on the Weierstrass curves (SPKI and raw SEC1 peer
//! keys), X25519 (raw and SPKI / PKCS#8 encoded) - plus the
//! `ec_prime_order_curves` parameter check.

use super::common::{
    Expected, Fields, Outcome, TestFile, check, check_eq, load, run_at_every_level, run_with,
};
use super::files::ec_agree as files;
use crate::bignum::BoxedUint;
use crate::ec::agreement::on_named_curve;
use crate::ec::{
    CurveId, EcPublicKey, EcdhPrivateKey, EcdhPublicKey, EcdsaPrivateKey, X25519PrivateKey,
};
use crate::keys::AnyPublicKey;
use std::prelude::rust_2021::*;

/// The Wycheproof curve name -> the crate's identifier (`None` = any curve
/// but P-256, P-384 and P-521, which the crate refuses as unsupported).
pub fn curve_id(name: &str) -> Option<CurveId> {
    Some(match name {
        "secp256r1" => CurveId::P256,
        "secp384r1" => CurveId::P384,
        "secp521r1" => CurveId::P521,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// ECDH
// ---------------------------------------------------------------------------

/// One ECDH case: `parse` turns the `public` bytes into a key on `curve`
/// (`None` = rejected), then `private * public` must equal `shared`.
fn ecdh_case<P>(curve: CurveId, case: &Fields, parse: P) -> Outcome
where
    P: FnOnce(CurveId, &[u8]) -> Option<EcPublicKey>,
{
    let Some(peer) = parse(curve, &case.hex("public")) else {
        return Outcome::Rejected;
    };
    on_named_curve!(curve, C => {
        let Ok(peer) = EcdhPublicKey::<C>::try_from(&peer) else {
            return Outcome::Rejected;
        };
        // The vector's scalar may carry a leading `00` sign byte or be shorter
        // than the order; `from_bytes` takes any big-endian width.
        match EcdhPrivateKey::<C>::from_bytes(&case.hex("private")) {
            Ok(sk) => check_eq(
                &sk.diffie_hellman(&peer),
                &case.hex("shared"),
                "shared secret",
            ),
            Err(_) => Outcome::Rejected,
        }
    })
}

/// `acceptable` policy for the ECDH API. The crate only parses
/// named-curve SPKIs through a strict DER reader, so explicit parameters
/// (`UnnamedCurve`, whatever else they claim) and sloppy encodings
/// (`InvalidAsn`) must stay rejected; compressed points are supported and
/// must yield the listed secret.
fn ecdh_strict(_: &Fields, case: &Fields) -> Option<Expected> {
    if case.has_flag("UnnamedCurve") || case.has_flag("InvalidAsn") {
        Some(Expected::Invalid)
    } else if case.has_flag("CompressedPoint") {
        Some(Expected::Valid)
    } else {
        None
    }
}

/// Run curves in parallel and split the slow P-521 files by case ID parity.
macro_rules! per_curve {
    ($run:ident: $($test:ident => $name:expr $(, $shard:literal)?);* $(;)?) => {$(
        #[test]
        fn $test() {
            let file = load($name);
            $(let file = file.select(|case| case.tc_id() % 2 == $shard);)?
            $run(&file);
        }
    )*};
}

// SPKI-encoded peer keys, one test for every curve with an
// `ecdh_<curve>.txt` file. A key on another curve (`WrongCurve`) parses but
// is not a peer key for this one; it does not become an `EcdhPublicKey` of it either.
per_curve! {ecdh_spki:
    ecdh_spki_secp256r1 => files::ecdh_secp256r1();
    ecdh_spki_secp384r1 => files::ecdh_secp384r1();
    ecdh_spki_secp521r1_even => files::ecdh_secp521r1(), 0;
    ecdh_spki_secp521r1_odd => files::ecdh_secp521r1(), 1;
}

fn ecdh_spki(file: &TestFile) {
    run_with(file, ecdh_strict, |group, case| {
        let curve = curve_id(group.str("curve")).expect("supported curve");
        ecdh_case(
            curve,
            case,
            |curve, der| match AnyPublicKey::from_spki_der(der) {
                Ok(AnyPublicKey::Ecdsa(k)) if k.curve() == curve => Some(k),
                _ => None,
            },
        )
    });
}

// Raw SEC1 peer points (uncompressed and compressed).
per_curve! {ecdh_ecpoint:
    ecdh_ecpoint_secp256r1 => files::ecdh_secp256r1_ecpoint();
    ecdh_ecpoint_secp384r1 => files::ecdh_secp384r1_ecpoint();
    ecdh_ecpoint_secp521r1_even => files::ecdh_secp521r1_ecpoint(), 0;
    ecdh_ecpoint_secp521r1_odd => files::ecdh_secp521r1_ecpoint(), 1;
}

fn ecdh_ecpoint(file: &TestFile) {
    run_with(file, ecdh_strict, |group, case| {
        let curve = curve_id(group.str("curve")).expect("supported curve");
        ecdh_case(curve, case, |curve, sec1| {
            EcPublicKey::from_sec1(curve, sec1).ok()
        })
    });
}

// ---------------------------------------------------------------------------
// Curve parameters
// ---------------------------------------------------------------------------

/// `v` without its leading zero bytes.
fn strip(v: &[u8]) -> &[u8] {
    let i = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    &v[i..]
}

/// Left-pads `v` to `len` bytes.
fn pad(v: &[u8], len: usize) -> Vec<u8> {
    let v = strip(v);
    let mut out = vec![0u8; len - v.len()];
    out.extend_from_slice(v);
    out
}

/// Uncompressed SEC1 encoding of `(x, y)`.
fn sec1(x: &[u8], y: &[u8]) -> Vec<u8> {
    [&[0x04][..], x, y].concat()
}

/// Checks the crate's built-in parameters against the listed ones through
/// the public API only: the generator must be on the curve and equal `1·G`,
/// `n` must be out of range for a scalar while `n − 1` is in range with
/// `(n − 1)·G = −G = (gx, p − gy)`, which pins `p`, `n`, `G` and - through
/// the on-curve test and the scalar multiplication - `a` and `b`. The
/// named-curve OID is pinned too, via a hand-built SPKI.
#[test]
fn ec_prime_order_curves() {
    check(files::ec_prime_order_curves(), |_, case| {
        let p = strip(&case.hex("p")).to_vec();
        let flen = p.len();
        let (gx, gy) = (pad(&case.hex("gx"), flen), pad(&case.hex("gy"), flen));
        let g = sec1(&gx, &gy);
        use crate::der::{encode_bit_string, encode_oid, encode_sequence};
        let arcs: Vec<u128> = case
            .str("oid")
            .split('.')
            .map(|a| a.parse().unwrap())
            .collect();
        let named = crate::der::OidBuf::from_arcs(&arcs).unwrap();
        let algid = encode_sequence(
            &[
                encode_oid(crate::oid!(1, 2, 840, 10045, 2, 1)),
                encode_oid(named.as_oid()),
            ]
            .concat(),
        );
        let spki = encode_sequence(&[algid, encode_bit_string(&g)].concat());
        let Some(curve) = curve_id(case.str("name")) else {
            return match AnyPublicKey::from_spki_der(&spki) {
                Err(crate::keys::PublicKeyError::UnknownCurve(id))
                    if id.oid() == named.as_oid() =>
                {
                    Outcome::Accepted
                }
                _ => Outcome::Wrong("excluded named curve was not rejected as unsupported"),
            };
        };
        let n = BoxedUint::from_be_bytes(&case.hex("n"));
        // Scalars are order-width; on every supported curve that is the
        // coordinate width, which this pins.
        let nlen = flen.max(n.bit_len().div_ceil(8));
        if nlen != curve.order_len() || flen != curve.field_len() {
            return Outcome::Wrong("field_len / order_len");
        }

        // Every supported curve has prime order; the API cannot express `h`.
        if case.int("h") != 1 {
            return Outcome::Wrong("cofactor");
        }
        let Ok(parsed) = EcPublicKey::from_sec1(curve, &g) else {
            return Outcome::Wrong("generator not on the crate's curve");
        };
        if parsed.to_sec1() != g {
            return Outcome::Wrong("generator round-trip");
        }
        let mul =
            |d: &[u8]| EcdsaPrivateKey::from_bytes(curve, d).map(|k| k.public_key().to_sec1());
        if mul(&[1]) != Ok(g.clone()) {
            return Outcome::Wrong("1*G");
        }
        if mul(&n.to_be_bytes(nlen).unwrap()).is_ok() {
            return Outcome::Wrong("n accepted as a scalar");
        }
        let neg_gy = BoxedUint::from_be_bytes(&p).sub(&BoxedUint::from_be_bytes(&gy));
        if mul(&n.sub(&BoxedUint::from_u64(1)).to_be_bytes(nlen).unwrap())
            != Ok(sec1(&gx, &neg_gy.to_be_bytes(flen).unwrap()))
        {
            return Outcome::Wrong("(n-1)*G != -G");
        }
        {
            match AnyPublicKey::from_spki_der(&spki) {
                Ok(AnyPublicKey::Ecdsa(k)) if k.curve() == curve && k.to_sec1() == g => {}
                _ => return Outcome::Wrong("named-curve OID"),
            }
        }
        Outcome::Accepted
    });
}

// ---------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------

/// XDH policy. `diffie_hellman` refuses a peer key whose product lands in
/// the small subgroup - an all-zero u-coordinate (`ZeroSharedSecret`; RFC
/// 7748 §6.1 MAY, RFC 8446 §7.4.2 MUST) - so those `acceptable` cases must
/// be rejected. Points on the twist and non-canonical u-coordinates are
/// handled exactly as RFC 7748 prescribes and must give the listed secret.
fn xdh_strict(_: &Fields, case: &Fields) -> Option<Expected> {
    Some(if case.has_flag("ZeroSharedSecret") {
        Expected::Invalid
    } else {
        Expected::Valid
    })
}

/// One XDH case: `public` is the decoded peer key (`None` = rejected, e.g.
/// the wrong length) and `dh` runs the private side.
fn xdh_case<const N: usize>(
    case: &Fields,
    public: Option<[u8; N]>,
    dh: impl FnOnce(&[u8; N]) -> Option<crate::SharedSecret<crate::ec::X25519PublicKey>>,
) -> Outcome {
    match public.and_then(|pk| dh(&pk)) {
        Some(z) => check_eq(&z, &case.hex("shared"), "shared secret"),
        None => Outcome::Rejected,
    }
}

#[test]
fn x25519() {
    let ran = run_at_every_level(files::x25519(), xdh_strict, |_, case| {
        xdh_case(case, case.hex_array("public"), |pk| {
            let sk = X25519PrivateKey::from_bytes(&case.hex_array("private")?);
            sk.diffie_hellman(&crate::ec::X25519PublicKey::from_bytes(*pk))
                .ok()
        })
    });
    #[cfg(target_arch = "x86_64")]
    ran.expect(
        crate::cpu::levels::Level::ICELAKE,
        crate::cpu::observed::Kernel::CURVE25519_IFMA_LADDER,
    );
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ran;
}

/// SPKI public / PKCS#8 private keys. `InvalidPublic` is an SPKI for another
/// algorithm (an EC named curve), which parses but is not an X25519 key.
#[test]
fn x25519_asn() {
    run_with(&load(files::x25519_asn()), xdh_strict, |_, case| {
        let public = match AnyPublicKey::from_spki_der(&case.hex("public")) {
            Ok(AnyPublicKey::X25519(k)) => Some(k.to_bytes()),
            _ => None,
        };
        xdh_case(case, public, |pk| {
            let sk = crate::keys::PrivateKeyReadOptions::new()
                .read_der_as::<X25519PrivateKey>(&case.hex("private"))
                .ok()?;
            sk.diffie_hellman(&crate::ec::X25519PublicKey::from_bytes(*pk))
                .ok()
        })
    });
}
