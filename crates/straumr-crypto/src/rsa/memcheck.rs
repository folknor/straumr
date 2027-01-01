//! Making a key, from its parts and anew, and the private operation on each of its ways,
//! with the factors, the private exponent and the randomness hidden. What is released: the
//! sizes, the modulus of a new key, the signatures, and the verdicts on the parts of a key,
//! on what was drawn and on each result.
//! Reading the parts from DER is not part of this.
use super::keygen::generate;
use super::private_op::{Blinder, full_for_test, raw_private_checked, salt_from};
use super::*;
use crate::bignum::BoxedUint;
use crate::cpu::observed::at_every_level;
use crate::hash::Sha256;
use crate::memcheck::{HiddenRng, all_hidden, check, hidden, released};
use crate::telemetry::Event;
use alloc::vec::Vec;
use straumr_base::wipe::Zeroizing;
use straumr_test_support::observed;

fn rng() -> HiddenRng<impl crate::rng::CryptoRng> {
    HiddenRng(crate::test_util::drbg(b"memcheck", b"rsa"))
}

fn secret(value: &BoxedUint) -> BoxedUint {
    let mut limbs = Zeroizing::new(value.as_limbs().to_vec());
    crate::memcheck::hide(&mut limbs[..]);
    BoxedUint::from_slice(&limbs)
}

fn is_secret(value: &BoxedUint) -> bool {
    let limbs = value.as_limbs().iter();
    limbs.clone().count() > 0 && limbs.copied().all(|x| hidden(&x.to_ne_bytes()) > 0)
}

/// `key` made again from its parts, the private ones hidden.
fn hidden_key(key: &RsaPrivateKey) -> RsaPrivateKey {
    let key = RsaPrivateKey::test_key(
        key.public.modulus().clone(),
        key.public.exponent().clone(),
        secret(key.d.arithmetic()),
        secret(key.crt.p.value.arithmetic()),
        secret(key.crt.q.value.arithmetic()),
        key.factors()
            .map(crate::bignum::SecretInt::arithmetic)
            .skip(2)
            .map(secret)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_derived(&key);
    key
}

/// The marks of the parts are on what is derived from them, as far as this looks.
fn assert_derived(key: &RsaPrivateKey) {
    let crt = &key.crt;
    for value in [
        crt.p.power.exponent().arithmetic(),
        crt.q.power.exponent().arithmetic(),
        crt.qinv.integer(),
    ] {
        assert!(is_secret(value));
    }
    for other in &crt.others {
        assert!(
            is_secret(other.factor.power.exponent().arithmetic()) && is_secret(other.t.integer())
        );
    }
    assert!(all_hidden(&key.blinding.seed[..]));
}

fn sign(key: &RsaPrivateKey) {
    let public = key.public_key();
    let mut rng = rng();
    // The first derives a blinding pair and the later ones update it.
    for _ in 0..3 {
        let (signature, count, lengths) = released(|| {
            key.sign_pkcs1v15_with_rng::<Sha256, _>(b"message", &mut rng)
                .unwrap()
        });
        assert!(count >= 1);
        assert_eq!(lengths[1], signature.len());
        assert_eq!(hidden(&signature), 0);
        public
            .verify_pkcs1v15::<Sha256>(b"message", crate::signature::Signature(&signature))
            .unwrap();
    }
    let pss = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest);
    let (signature, count, lengths) = released(|| pss.sign(key, b"message", &mut rng).unwrap());
    assert!(count >= 1);
    assert_eq!(lengths[1], signature.len());
    assert_eq!(hidden(&signature), 0);
    pss.verify(public, b"message", crate::signature::Signature(&signature))
        .unwrap();
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn signing() {
    check("rsa::memcheck::signing", || {
        at_every_level("RSA signing", || {
            sign(&hidden_key(&crate::test_util::rsa_test_key_a()));
            // More than two factors have more of a CRT.
            sign(&hidden_key(&fixtures::three_prime_key(b"memcheck")));
        });
    });
}

/// The ways that are taken when the blinding pair is in use elsewhere and after a fault,
/// and that the result of each depends on the key until it is released.
#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn the_other_private_operations() {
    check("rsa::memcheck::the_other_private_operations", || {
        at_every_level("RSA private operation", || {
            let mut key = hidden_key(&crate::test_util::rsa_test_key_a());
            let c = BoxedUint::from_u64(2);
            let salt = salt_from(&mut rng()).unwrap();
            let pair = Blinder::draw(&key, 1, &salt, &c).unwrap();
            assert!(is_secret(pair.a.stored()) && is_secret(pair.b.stored()));
            assert!(is_secret(&full_for_test(&key, &c, &pair)));
            let work = || raw_private_checked(&key, &c, &salt).unwrap();
            let m = key.blinding.cache.held_during(work);
            assert!(is_secret(&m));

            key.crt
                .p
                .power
                .corrupt(secret(&BoxedUint::from_u64(0x1337)));
            let (m, told) = observed(|| raw_private_checked(&key, &c, &salt).unwrap());
            assert_eq!(told, [Event::RsaFault { recovered: true }]);
            assert!(is_secret(&m));
        });
    });
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn generation() {
    check("rsa::memcheck::generation", || {
        at_every_level("RSA key generation", || {
            let e = BoxedUint::from_u64(65537);
            let key = generate(512, &e, &mut rng(), &super::RsaPolicy::LEGACY).unwrap();
            assert_eq!(key.public.modulus().bit_len(), 512);
            assert!(
                [
                    key.crt.p.value.arithmetic(),
                    key.crt.q.value.arithmetic(),
                    key.d.arithmetic()
                ]
                .into_iter()
                .all(is_secret)
            );
            assert_derived(&key);
        });
    });
}
