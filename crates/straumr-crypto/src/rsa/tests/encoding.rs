use super::{
    Factors, ModulusSizes, PrivateComponents, SuppliedCrt, gen_small_key, inv_mod_boxed,
    test_key_pair, validate_private_components,
};
use crate::hash::Sha256;
use crate::test_util::rsa_test_key_a;

use crate::algorithm_oid::RSA_ENCRYPTION;
use crate::bignum::{BoxedUint, Uint};
use crate::der::{
    Reader, encode_integer, encode_null, encode_octet_string, encode_oid, encode_sequence,
};
use crate::rsa::{Error, RsaPrivateKey, RsaPublicKey};
use alloc::vec::Vec;

fn rsa_encryption_algid() -> Vec<u8> {
    encode_sequence(&[encode_oid(RSA_ENCRYPTION), encode_null()].concat())
}

fn uint_be<const N: usize>(n: &Uint<N>) -> Vec<u8> {
    let mut b = vec![0; N * 8];
    n.write_be_bytes(&mut b);
    b
}

fn minimal_octets(n: &BoxedUint) -> Vec<u8> {
    n.to_be_bytes(n.limbs() * 8).unwrap()
}

/// The wipe-on-drop encoders used for private-key export must produce
/// exactly the bytes of the generic `crate::der` writers.
#[test]
fn secret_der_helpers_match_generic_encoders() {
    for v in [
        &[][..],
        &[0],
        &[0, 0, 0],
        &[1],
        &[0x7f],
        &[0x80],
        &[0, 0, 0x80, 1],
        &[0, 0x12, 0x34],
    ] {
        assert_eq!(
            crate::der::SecretWriter::integer(v).as_ref(),
            encode_integer(v).as_slice()
        );
    }
    for len in [0usize, 1, 127, 128, 255, 256, 65535, 65536, 70000] {
        let content = alloc::vec![0xa5u8; len];
        let integer = crate::der::SecretWriter::integer(&content);
        assert_eq!(integer.as_ref(), encode_integer(&content).as_slice());
        assert_eq!(
            crate::der::SecretWriter::tlv(crate::der::tag::Tag::OCTET_STRING, &content).as_ref(),
            encode_octet_string(&content).as_slice()
        );
    }
    assert_eq!(
        crate::der::SecretWriter::sequence(&[
            (&crate::der::Encoded::integer(&[1, 2])).into(),
            (&crate::der::SecretWriter::integer(&[3])).into(),
        ])
        .as_ref(),
        &[0x30, 7, 2, 2, 1, 2, 2, 1, 3][..]
    );
}

#[test]
fn public_key_der_pem_roundtrip() {
    let pk = rsa_test_key_a().public_key().clone();

    let der = pk.to_pkcs1_der();
    assert_eq!(der[0], 0x30); // SEQUENCE
    assert_eq!(
        RsaPublicKey::from_pkcs1_der(&der).unwrap().to_pkcs1_der(),
        der
    );

    let pem = pk.to_pkcs1_pem();
    assert_eq!(
        RsaPublicKey::from_pkcs1_pem(&pem).unwrap().to_pkcs1_der(),
        der
    );
}

#[test]
fn private_key_der_pem_roundtrip() {
    let key = rsa_test_key_a();

    let der = key.to_pkcs1_der();
    let decoded = RsaPrivateKey::from_pkcs1_der(&der).unwrap();
    assert_eq!(decoded.modulus(), key.modulus());
    assert_eq!(
        decoded.private_exponent().arithmetic(),
        key.private_exponent().arithmetic()
    );
    assert_eq!(
        decoded
            .factors()
            .map(crate::bignum::SecretInt::arithmetic)
            .collect::<Vec<_>>(),
        key.factors()
            .map(crate::bignum::SecretInt::arithmetic)
            .collect::<Vec<_>>()
    );

    let pem = key.to_pkcs1_pem();
    let decoded = crate::keys::PrivateKeyReadOptions::new()
        .pem_format(crate::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(&pem)
        .unwrap();
    assert_eq!(decoded.modulus(), key.modulus());
}

#[test]
fn serialized_keys_still_work() {
    // Sign with a key round-tripped through PEM; verify with the public key
    // round-tripped through DER.
    let key = rsa_test_key_a();
    let priv_pem = key.to_pkcs1_pem();
    let pub_der = key.public_key().to_pkcs1_der();
    let priv2 = crate::keys::PrivateKeyReadOptions::new()
        .pem_format(crate::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(&priv_pem)
        .unwrap();
    let pub2 = RsaPublicKey::from_pkcs1_der(&pub_der).unwrap();

    let sig = priv2.sign_pkcs1v15::<Sha256>(b"serialized").unwrap();
    assert!(
        pub2.verify_pkcs1v15::<Sha256>(b"serialized", crate::signature::Signature(&sig))
            .is_ok()
    );
}

// ---- SPKI / PKCS#8 round-trip and reject tests ----

#[test]
fn pkcs8_der_roundtrip() {
    let key = rsa_test_key_a();
    let der = key.to_pkcs8_der();
    assert_eq!(der[0], 0x30);
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .read_der_as::<RsaPrivateKey>(&der)
        .unwrap();
    assert_eq!(parsed.modulus(), key.modulus());
    assert_eq!(
        parsed.private_exponent().arithmetic(),
        key.private_exponent().arithmetic()
    );
    assert_eq!(
        parsed
            .factors()
            .map(crate::bignum::SecretInt::arithmetic)
            .collect::<Vec<_>>(),
        key.factors()
            .map(crate::bignum::SecretInt::arithmetic)
            .collect::<Vec<_>>()
    );
}

#[test]
fn pkcs8_pem_roundtrip() {
    let key = rsa_test_key_a();
    let pem = key.to_pkcs8_pem();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .pem_format(crate::keys::PrivateFormat::Pkcs8)
        .read_pem_as::<RsaPrivateKey>(&pem)
        .unwrap();
    assert_eq!(parsed.modulus(), key.modulus());
}

/// RFC 8017 A.1.2: `version` must be 0 for the two-prime `RSAPrivateKey`.
/// The parser used to read and discard the field, accepting `version = 1`
/// (the multi-prime marker) or any other value.
#[test]
fn from_pkcs1_der_rejects_nonzero_version() {
    {
        let key = rsa_test_key_a();
        let der = key.to_pkcs1_der();
        // The outer SEQUENCE body starts with the canonical `INTEGER 0`.
        let body = Reader::new(&der)
            .read_tlv(crate::der::tag::SEQUENCE)
            .unwrap();
        assert_eq!(&body[..3], &[0x02, 0x01, 0x00], "version = 0 leads");
        assert!(RsaPrivateKey::from_pkcs1_der(&der).is_ok());
        for bad_version in [
            &[0x02u8, 0x01, 0x01][..], // version = 1 (multi-prime marker)
            &[0x02, 0x01, 0x02],       // undefined
            &[0x02, 0x02, 0x00, 0x00], // non-canonical encoding of 0
        ] {
            let patched = encode_sequence(&[bad_version, &body[3..]].concat());
            assert!(
                RsaPrivateKey::from_pkcs1_der(&patched).is_err(),
                "version {bad_version:02x?} must be rejected"
            );
        }
    }
    {
        use crate::der::{Reader, encode_sequence, tag};
        let sk = gen_small_key(b"rsa-pkcs1-version");
        let der = sk.to_pkcs1_der();
        // The outer SEQUENCE body starts with the canonical `INTEGER 0`.
        let body = Reader::new(&der).read_tlv(tag::SEQUENCE).unwrap();
        assert_eq!(&body[..3], &[0x02, 0x01, 0x00], "version = 0 leads");
        // Sanity: the untouched blob still parses.
        assert!(RsaPrivateKey::from_pkcs1_der(&der).is_ok());
        for bad_version in [
            &[0x02u8, 0x01, 0x01][..], // version = 1 (multi-prime marker)
            &[0x02, 0x01, 0x02],       // undefined
            &[0x02, 0x02, 0x00, 0x00], // non-canonical encoding of 0
        ] {
            let patched = encode_sequence(&[bad_version, &body[3..]].concat());
            assert!(
                RsaPrivateKey::from_pkcs1_der(&patched).is_err(),
                "version {bad_version:02x?} must be rejected"
            );
        }
    }
}

/// PKCS#1 public-key DER carrying an even public exponent must be
/// rejected (the `is_odd` gate of `validate_public_exponent`).
#[test]
fn from_pkcs1_der_rejects_even_exponent() {
    {
        let pk = rsa_test_key_a().public_key().clone();
        let n_bytes = minimal_octets(pk.modulus());
        let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&[4])].concat());
        assert!(RsaPublicKey::from_pkcs1_der(&der).is_err());
    }
    {
        use crate::der::{encode_integer, encode_sequence};
        let (_, public) = test_key_pair();
        let n_bytes = public.modulus().to_be_bytes(256).unwrap();
        // e = 4 (even, < 3 false but evenness gate fires).
        let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&[4])].concat());
        assert!(RsaPublicKey::from_pkcs1_der(&der).is_err());
    }
}

/// An even modulus of a permitted size must be rejected as an error and never
/// reach `BoxedMontModulus::new`, which panics on one. The key of a certificate
/// is read this way, so whoever sends it chooses the modulus.
#[test]
fn from_pkcs1_der_rejects_even_modulus() {
    let pk = rsa_test_key_a().public_key().clone();
    // Clear bit 0 of the real 2048-bit modulus to make it even while keeping
    // its bit length above the size floor, so the odd-modulus gate is what
    // fires (not the size floor).
    let even_n = pk.modulus().sub(&BoxedUint::from_u64(1));
    assert!(!even_n.is_odd(), "test modulus must be even");
    let n_bytes = minimal_octets(&even_n);
    let e_bytes = uint_be(&Uint::<32>::from_u64(65537));
    let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&e_bytes)].concat());
    assert_eq!(
        RsaPublicKey::from_pkcs1_der(&der).err(),
        Some(Error::EvenModulus)
    );
}

/// A modulus below the default floor must be rejected by the parser.
#[test]
fn from_pkcs1_der_rejects_undersized_modulus() {
    // A 512-bit odd modulus (top bit set, low bit set): well-formed shape,
    // but far below the 1024-bit default floor.
    let mut raw = [0u8; 64];
    raw[0] = 0x80;
    raw[63] = 0x01;
    let small_n = Uint::<32>::from_be_bytes(&raw);
    assert_eq!(small_n.bit_len(), 512);
    let n_bytes = uint_be(&small_n);
    let e_bytes = uint_be(&Uint::<32>::from_u64(65537));
    let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&e_bytes)].concat());
    assert_eq!(
        RsaPublicKey::from_pkcs1_der(&der).err(),
        Some(Error::ModulusBits {
            bits: 512,
            allowed: crate::rsa::ModulusSizes::DEFAULT
        })
    );
}

/// `e = 1` is the canonical degenerate exponent (encryption is the
/// identity); rejected at parse time.
#[test]
fn from_pkcs1_der_rejects_unit_exponent() {
    let pk = rsa_test_key_a().public_key().clone();
    let n_bytes = minimal_octets(pk.modulus());
    let der = encode_sequence(&[encode_integer(&n_bytes), encode_integer(&[1])].concat());
    assert!(RsaPublicKey::from_pkcs1_der(&der).is_err());
}

/// PKCS#1 private-key DER whose modulus does not equal `p · q` must be
/// rejected. Construct a key by taking a real key A and grafting key B's
/// modulus over A's primes - the `p · q == n` check then fires.
#[test]
fn from_pkcs1_der_rejects_mismatched_modulus() {
    {
        let key_a = rsa_test_key_a();
        let (p, q) = key_a.first_pair();
        let (p, q) = (p.arithmetic(), q.arithmetic());
        // Modulus from key A's public key, then perturb the low byte to
        // ensure `p · q != n` while keeping the length identical.
        let mut n_bytes = minimal_octets(key_a.modulus());
        // Flip the low byte; if it's already an odd value, this still moves
        // n outside `p·q`.
        let last = n_bytes.len() - 1;
        n_bytes[last] ^= 2;
        let der = encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&n_bytes),
                encode_integer(&minimal_octets(key_a.exponent())),
                encode_integer(&minimal_octets(key_a.private_exponent().arithmetic())),
                encode_integer(&minimal_octets(p)),
                encode_integer(&minimal_octets(q)),
                encode_integer(&[1]),
                encode_integer(&[1]),
                encode_integer(&[1]),
            ]
            .concat(),
        );
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der(&der),
            Err(Error::InvalidKey(crate::rsa::KeyFault::Product))
        ));
    }
    {
        use crate::der::{encode_integer, encode_sequence};
        let sk_a = gen_small_key(b"rsa-pkcs1-pq-a");
        let sk_b = gen_small_key(b"rsa-pkcs1-pq-b");
        let be = |v: &BoxedUint| v.minimal_be_bytes();
        // Take sk_a's everything but graft sk_b's modulus on top.
        let one = BoxedUint::from_u64(1);
        let dp = sk_a
            .d
            .arithmetic()
            .reduce(&sk_a.crt.p.value.arithmetic().sub(&one));
        let dq = sk_a
            .d
            .arithmetic()
            .reduce(&sk_a.crt.q.value.arithmetic().sub(&one));
        let qinv =
            inv_mod_boxed(sk_a.crt.q.value.arithmetic(), sk_a.crt.p.value.arithmetic()).unwrap();
        let der = encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be(sk_b.modulus())), // mismatched n
                encode_integer(&be(sk_a.public.exponent())),
                encode_integer(&be(sk_a.d.arithmetic())),
                encode_integer(&be(sk_a.crt.p.value.arithmetic())),
                encode_integer(&be(sk_a.crt.q.value.arithmetic())),
                encode_integer(&be(&dp)),
                encode_integer(&be(&dq)),
                encode_integer(&be(&qinv)),
            ]
            .concat(),
        );
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der(&der),
            Err(Error::InvalidKey(crate::rsa::KeyFault::Product))
        ));
    }
}

/// `p = q` is rejected: the resulting `n = p²` has only one prime
/// factor, `qInv = q⁻¹ mod p` is undefined (gcd is `p`, not `1`), and
/// every CRT-using path silently produces wrong output.
#[test]
fn from_pkcs1_der_rejects_equal_primes() {
    {
        let key = rsa_test_key_a();
        let (p, _q) = key.first_pair();
        let (p, _q) = (p.arithmetic(), _q.arithmetic());
        let n_sq_lo = p.mul(p);
        let der = encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&minimal_octets(&n_sq_lo)),
                encode_integer(&minimal_octets(key.exponent())),
                encode_integer(&minimal_octets(key.private_exponent().arithmetic())),
                encode_integer(&minimal_octets(p)),
                encode_integer(&minimal_octets(p)), // q := p
                encode_integer(&[1]),
                encode_integer(&[1]),
                encode_integer(&[1]),
            ]
            .concat(),
        );
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der(&der),
            Err(Error::InvalidKey(crate::rsa::KeyFault::RepeatedFactor))
        ));
    }
    {
        use crate::der::{encode_integer, encode_sequence};
        let sk = gen_small_key(b"rsa-pkcs1-eq-primes");
        let be = |v: &BoxedUint| v.minimal_be_bytes();
        // Forge a key with p = q = sk.crt.p.value.arithmetic(). Then n = p² is the modulus we present.
        let p_sq = sk.crt.p.value.arithmetic().mul(sk.crt.p.value.arithmetic());
        let der = encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be(&p_sq)),
                encode_integer(&be(sk.public.exponent())),
                encode_integer(&be(sk.d.arithmetic())),
                encode_integer(&be(sk.crt.p.value.arithmetic())),
                encode_integer(&be(sk.crt.p.value.arithmetic())), // q := p
                // Equal factors are refused before the CRT comparison.
                encode_integer(&[1]),
                encode_integer(&[1]),
                encode_integer(&[1]),
            ]
            .concat(),
        );
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der(&der),
            Err(Error::InvalidKey(crate::rsa::KeyFault::RepeatedFactor))
        ));
    }
}

/// `p ≤ 1` (here `p = 1`) is rejected - the boundary value that would
/// otherwise compute `qInv = 0` silently.
#[test]
fn from_pkcs1_der_rejects_unit_prime() {
    let key = rsa_test_key_a();
    let (_p, q) = key.first_pair();
    let (_p, q) = (_p.arithmetic(), q.arithmetic());
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&minimal_octets(key.modulus())),
            encode_integer(&minimal_octets(key.exponent())),
            encode_integer(&minimal_octets(key.private_exponent().arithmetic())),
            encode_integer(&[1]), // p = 1
            encode_integer(&minimal_octets(q)),
            encode_integer(&[1]),
            encode_integer(&[1]),
            encode_integer(&[1]),
        ]
        .concat(),
    );
    assert!(matches!(
        RsaPrivateKey::from_pkcs1_der(&der),
        Err(Error::InvalidKey(crate::rsa::KeyFault::FactorSize))
    ));
}

/// Builds a structurally consistent (`p · q = n`, both odd and `> 1`,
/// `e·d ≡ 1` in both prime fields) PKCS#1 private-key blob with a modulus
/// of roughly `2 × half_bits` bits from two arbitrary odd half-width
/// factors - primality is irrelevant to the width gate under test, but
/// `d` must invert `e` mod `p−1` and `q−1`, and `q` must have an inverse
/// mod `p`, or the parser refuses a blob that passes the gate.
fn synthetic_private_der(half_bits: usize) -> Vec<u8> {
    let half_bytes = half_bits.div_ceil(8);
    let mut p_raw = alloc::vec![0x5au8; half_bytes];
    p_raw[0] |= 0x80;
    p_raw[half_bytes - 1] |= 0x01;
    let mut q_raw = alloc::vec![0xa5u8; half_bytes];
    q_raw[0] |= 0x80;
    q_raw[half_bytes - 1] |= 0x01;
    let p = Uint::<32>::from_be_bytes(&p_raw);
    let q = Uint::<32>::from_be_bytes(&q_raw);
    let e = Uint::<32>::from_u64(65537);
    // `d = e^-1 mod (p−1)(q−1)` satisfies the parser's per-prime check.
    // Nudge `p` upward (staying odd) until `e` is invertible mod φ and `q` mod `p`.
    let (p, q, n, d, qinv) = {
        use crate::bignum::test_support::inverse_oracle::inv_mod;
        let one = Uint::<32>::ONE;
        let mut p = p;
        loop {
            let (n, hi) = p.mul_wide(&q);
            assert_eq!(hi, Uint::<32>::ZERO);
            let phi = p.wrapping_sub(&one).mul_wide(&q.wrapping_sub(&one)).0;
            if let (Some(d), Some(qinv)) = (inv_mod(&e, &phi), inv_mod(&q, &p)) {
                break (p, q, n, d, qinv);
            }
            p = p.wrapping_add(&Uint::<32>::from_u64(2));
        }
    };
    encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&uint_be(&n)),
            encode_integer(&uint_be(&e)),
            encode_integer(&uint_be(&d)),
            encode_integer(&uint_be(&p)),
            encode_integer(&uint_be(&q)),
            encode_integer(&uint_be(&d.reduce(&p.wrapping_sub(&Uint::ONE)))),
            encode_integer(&uint_be(&d.reduce(&q.wrapping_sub(&Uint::ONE)))),
            encode_integer(&uint_be(&qinv)),
        ]
        .concat(),
    )
}

/// A `d` that does not invert `e` in the prime fields is refused at parse
/// time: the CRT recombination assumes `e·dP ≡ 1 mod p−1` (and the same
/// for `q`), and a key that violates it emits wrong signatures whose
/// halves can reveal a factor of `n`.
#[test]
fn parser_rejects_inconsistent_private_exponent() {
    // Take a valid blob and bump `d` by 2 (keeping every other field).
    let der = synthetic_private_der(1024);
    let mut reader = Reader::new(&der);
    let mut seq = reader.read_sequence().unwrap();
    let _ = seq.read_integer_body().unwrap();
    fn read_uint(seq: &mut Reader<'_>) -> Uint<32> {
        let body = seq.read_unsigned_integer().unwrap().body();
        Uint::from_be_bytes(body.strip_prefix(&[0]).unwrap_or(body))
    }
    let n = read_uint(&mut seq);
    let e = read_uint(&mut seq);
    let d = read_uint(&mut seq);
    let p = read_uint(&mut seq);
    let q = read_uint(&mut seq);
    RsaPrivateKey::from_pkcs1_der(&der).expect("the honest blob parses");

    let bad_d = d.wrapping_sub(&Uint::<32>::from_u64(2));
    let bad = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&uint_be(&n)),
            encode_integer(&uint_be(&e)),
            encode_integer(&uint_be(&bad_d)),
            encode_integer(&uint_be(&p)),
            encode_integer(&uint_be(&q)),
            encode_integer(&[1]),
            encode_integer(&[1]),
            encode_integer(&[1]),
        ]
        .concat(),
    );
    assert!(matches!(
        RsaPrivateKey::from_pkcs1_der(&bad),
        Err(Error::InvalidKey(crate::rsa::KeyFault::Inverse))
    ));
}

/// The signature width follows the actual modulus, including when
/// its top limb is only partly occupied.
#[test]
fn non_limb_aligned_modulus_uses_minimal_octets() {
    for (half, width) in [(1000, 250), (1021, 256)] {
        let key = RsaPrivateKey::from_pkcs1_der(&synthetic_private_der(half)).unwrap();
        let public = RsaPublicKey::from_pkcs1_der(&key.public_key().to_pkcs1_der()).unwrap();
        assert_eq!(key.public.k, width);
        assert_eq!(public.k, width);
        assert_eq!(key.modulus(), public.modulus());
    }
}

#[test]
fn private_parser_enforces_min_bits() {
    // Build a 512-bit blob directly in Uint<8> terms.
    let mut p_raw = [0x5au8; 32];
    p_raw[0] |= 0x80;
    p_raw[31] |= 0x01;
    let mut q_raw = [0xa5u8; 32];
    q_raw[0] |= 0x80;
    q_raw[31] |= 0x01;
    let p = Uint::<8>::from_be_bytes(&p_raw);
    let q = Uint::<8>::from_be_bytes(&q_raw);
    let (n, hi) = p.mul_wide(&q);
    assert_eq!(hi, Uint::<8>::ZERO);
    assert_eq!(n.bit_len(), 512);
    let e = Uint::<8>::from_u64(65537);
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&uint_be(&n)),
            encode_integer(&uint_be(&e)),
            encode_integer(&uint_be(&e)),
            encode_integer(&uint_be(&p)),
            encode_integer(&uint_be(&q)),
            encode_integer(&[1]),
            encode_integer(&[1]),
            encode_integer(&[1]),
        ]
        .concat(),
    );
    assert!(matches!(
        RsaPrivateKey::from_pkcs1_der(&der),
        Err(Error::ModulusBits { .. })
    ));
}

/// `d = 0` and `d ≥ n` are rejected by the private
/// parser; the genuine `d` still parses.
#[test]
fn from_pkcs1_der_rejects_private_exponent_out_of_range() {
    {
        let key = rsa_test_key_a();
        let (p, q) = key.first_pair();
        let (p, q) = (p.arithmetic(), q.arithmetic());
        let blob = |d: &[u8]| {
            encode_sequence(
                &[
                    encode_integer(&[0]),
                    encode_integer(&minimal_octets(key.modulus())),
                    encode_integer(&minimal_octets(key.exponent())),
                    encode_integer(d),
                    encode_integer(&minimal_octets(p)),
                    encode_integer(&minimal_octets(q)),
                    encode_integer(&minimal_octets(crate::rsa::fixtures::crt_params(&key).0)),
                    encode_integer(&minimal_octets(crate::rsa::fixtures::crt_params(&key).1)),
                    encode_integer(&minimal_octets(crate::rsa::fixtures::crt_params(&key).2)),
                ]
                .concat(),
            )
        };
        assert!(
            RsaPrivateKey::from_pkcs1_der(&blob(&minimal_octets(
                key.private_exponent().arithmetic()
            )))
            .is_ok()
        );
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der(&blob(&[0])),
            Err(Error::InvalidKey(crate::rsa::KeyFault::PrivateExponent))
        ));
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der(&blob(&minimal_octets(key.modulus()))),
            Err(Error::InvalidKey(crate::rsa::KeyFault::PrivateExponent))
        ));
    }
    {
        use crate::der::{encode_integer, encode_sequence};
        let key = rsa_test_key_a();
        let (p, q) = key.first_pair();
        let (p, q) = (p.arithmetic(), q.arithmetic());
        let blob = |d: &[u8]| {
            encode_sequence(
                &[
                    encode_integer(&[0]),
                    encode_integer(&be32(key.modulus())),
                    encode_integer(&be32(key.exponent())),
                    encode_integer(d),
                    encode_integer(&be32(p)),
                    encode_integer(&be32(q)),
                    encode_integer(&be32(crate::rsa::fixtures::crt_params(&key).0)),
                    encode_integer(&be32(crate::rsa::fixtures::crt_params(&key).1)),
                    encode_integer(&be32(crate::rsa::fixtures::crt_params(&key).2)),
                ]
                .concat(),
            )
        };
        assert!(
            RsaPrivateKey::from_pkcs1_der(&blob(&be32(key.private_exponent().arithmetic())))
                .is_ok()
        );
        assert!(RsaPrivateKey::from_pkcs1_der(&blob(&[0])).is_err(), "d = 0");
        assert!(
            RsaPrivateKey::from_pkcs1_der(&blob(&be32(key.modulus()))).is_err(),
            "d = n"
        );
        // d = n + 1, encoded one byte wider.
        let np1 = BoxedUint::from_be_bytes(&be32(key.modulus()))
            .add(&BoxedUint::from_u64(1))
            .to_be_bytes(257)
            .unwrap();
        assert!(RsaPrivateKey::from_pkcs1_der(&blob(&np1)).is_err(), "d > n");
    }
}

/// A 2000-bit public exponent (`< n`, odd) is rejected by the
/// public parser.
#[test]
fn from_pkcs1_der_rejects_oversized_exponent() {
    let pk = rsa_test_key_a().public_key().clone();
    let mut e_raw = [0u8; 250];
    e_raw[0] = 0x80;
    e_raw[249] = 0x01;
    let big_e = Uint::<32>::from_be_bytes(&e_raw);
    assert_eq!(big_e.bit_len(), 2000);
    assert!(BoxedUint::from_be_bytes(&e_raw).lt(pk.modulus()));
    let pkcs1 = encode_sequence(
        &[
            encode_integer(&minimal_octets(pk.modulus())),
            encode_integer(&e_raw),
        ]
        .concat(),
    );
    assert!(matches!(
        RsaPublicKey::from_pkcs1_der(&pkcs1),
        Err(Error::ExponentBits {
            bits: 2000,
            max: 256
        })
    ));
}

/// PKCS#8 wraps PKCS#1 - degenerate components must be rejected after
/// the outer envelope unwraps cleanly.
#[test]
fn from_pkcs8_der_rejects_mismatched_modulus() {
    let key_a = rsa_test_key_a();
    let (p, q) = key_a.first_pair();
    let (p, q) = (p.arithmetic(), q.arithmetic());
    let mut n_bytes = minimal_octets(key_a.modulus());
    let last = n_bytes.len() - 1;
    n_bytes[last] ^= 2;
    let pkcs1 = encode_sequence(
        &[
            encode_integer(&[0]),
            encode_integer(&n_bytes),
            encode_integer(&minimal_octets(key_a.exponent())),
            encode_integer(&minimal_octets(key_a.private_exponent().arithmetic())),
            encode_integer(&minimal_octets(p)),
            encode_integer(&minimal_octets(q)),
            encode_integer(&[1]),
            encode_integer(&[1]),
            encode_integer(&[1]),
        ]
        .concat(),
    );
    let der = encode_sequence(
        &[
            encode_integer(&[0]),
            rsa_encryption_algid(),
            encode_octet_string(&pkcs1),
        ]
        .concat(),
    );
    assert!(matches!(
        crate::keys::PrivateKeyReadOptions::new().read_der_as::<RsaPrivateKey>(&der),
        Err(crate::keys::PrivateKeyError::Rsa(Error::InvalidKey(
            crate::rsa::KeyFault::Product
        )))
    ));
}

#[test]
fn public_key_from_pkcs1_der() {
    let key = rsa_test_key_a();
    let der = key.public_key().to_pkcs1_der();
    let public = RsaPublicKey::from_pkcs1_der(&der).unwrap();
    assert_eq!(public.modulus().bit_len(), 2048);

    let sig = key.sign_pkcs1v15::<Sha256>(b"via der").unwrap();
    public
        .verify_pkcs1v15::<Sha256>(b"via der", crate::signature::Signature(&sig))
        .unwrap();
}

/// A 32768-bit SPKI/PKCS#1 modulus must be rejected at parse time so
/// `BoxedMontModulus::new` doesn't run a quadratic R² precomputation on
/// attacker-supplied huge keys.
#[test]
fn rsa_rejects_modulus_above_16384_bits() {
    use crate::der::{encode_integer, encode_sequence};
    // 32768-bit modulus = 4096 bytes. The leading byte must be < 0x80 so
    // the DER INTEGER is unambiguously positive without a leading zero.
    let mut n = alloc::vec![0xffu8; 4096];
    n[0] = 0x7f;
    let e = [0x01, 0x00, 0x01];
    let der = encode_sequence(&[encode_integer(&n), encode_integer(&e)].concat());
    assert!(RsaPublicKey::from_pkcs1_der(&der).is_err());
}

/// Big-endian bytes of a test-key component, for hand-built
/// PKCS#1 blobs.
fn be32(u: &BoxedUint) -> Vec<u8> {
    let mut b = vec![0u8; 256];
    u.write_be_bytes(&mut b).unwrap();
    b
}

/// An SPKI whose public exponent is wider than 256 bits (here
/// 2000 bits, still `< n`) must be rejected on every parse path - the
/// public op would otherwise cost ~2000 squarings per verification.
#[test]
fn rejects_public_exponent_above_256_bits() {
    let (_, public) = test_key_pair();
    let n = public.modulus().clone();
    // 2000-bit odd e: 250 bytes, top bit set, low bit set.
    let mut e_bytes = vec![0u8; 250];
    e_bytes[0] = 0x80;
    e_bytes[249] = 0x01;
    let big_e = BoxedUint::from_be_bytes(&e_bytes);
    assert_eq!(big_e.bit_len(), 2000);
    assert!(big_e.lt(&n), "e must still be below n for this test");
    assert!(matches!(
        RsaPublicKey::try_new(n.clone(), big_e.clone()),
        Err(Error::ExponentBits {
            bits: 2000,
            max: 256
        })
    ));
    // No key has such an exponent, so both forms are written by hand. One bit too many is
    // refused too.
    let mut e257 = vec![0u8; 33];
    e257[0] = 1;
    e257[32] = 1;
    for (e, bits) in [(&e_bytes, 2000), (&e257, 257)] {
        use crate::der::{Parameters, algorithm_identifier, encode_bit_string, encode_integer};
        let refusal = Error::ExponentBits { bits, max: 256 };
        let n = n.minimal_be_bytes();
        let pkcs1 = crate::der::encode_sequence(&[encode_integer(&n), encode_integer(e)].concat());
        assert_eq!(RsaPublicKey::from_pkcs1_der(&pkcs1).err(), Some(refusal));
        let rsa = algorithm_identifier(crate::algorithm_oid::RSA_ENCRYPTION, Parameters::Null);
        let spki = crate::der::encode_sequence(&[rsa, encode_bit_string(&pkcs1)].concat());
        assert_eq!(
            crate::keys::AnyPublicKey::from_spki_der(&spki).err(),
            Some(refusal.into())
        );
        // It is the same for a private key, before its secret parts are read.
        let private = crate::der::encode_sequence(
            &[encode_integer(&[0]), encode_integer(&n), encode_integer(e)].concat(),
        );
        assert_eq!(RsaPrivateKey::from_pkcs1_der(&private).err(), Some(refusal));
    }
    // A 256-bit odd e is the boundary and still accepted.
    let mut e_bytes = vec![0u8; 32];
    e_bytes[0] = 0x80;
    e_bytes[31] = 0x01;
    let e256 = BoxedUint::from_be_bytes(&e_bytes);
    assert_eq!(e256.bit_len(), 256);
    let key = RsaPublicKey::try_new(n, e256).unwrap();
    let der = key.to_pkcs1_der();
    assert!(RsaPublicKey::from_pkcs1_der(&der).is_ok());
}

/// A PKCS#1 blob whose `d` does not invert `e` in the prime fields is
/// rejected at parse time (RFC 8017 §3.2) rather than producing a key
/// whose CRT halves disagree at signing time.
#[test]
fn from_pkcs1_der_rejects_inconsistent_private_exponent() {
    use crate::der::{encode_integer, encode_sequence};
    let key = rsa_test_key_a();
    let be = |v: &BoxedUint| v.minimal_be_bytes();
    let der = |d: &BoxedUint| {
        encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be(key.public.modulus())),
                encode_integer(&be(key.public.exponent())),
                encode_integer(&be(d)),
                encode_integer(&be(key.crt.p.value.arithmetic())),
                encode_integer(&be(key.crt.q.value.arithmetic())),
                encode_integer(&be(crate::rsa::fixtures::crt_params(&key).0)),
                encode_integer(&be(crate::rsa::fixtures::crt_params(&key).1)),
                encode_integer(&be(crate::rsa::fixtures::crt_params(&key).2)),
            ]
            .concat(),
        )
    };
    // The honest key round-trips...
    RsaPrivateKey::from_pkcs1_der(&der(key.d.arithmetic())).expect("valid key must parse");
    // ...a corrupted private exponent does not.
    assert!(
        RsaPrivateKey::from_pkcs1_der(&der(&key.d.arithmetic().sub(&BoxedUint::from_u64(2))))
            .is_err()
    );
}

// ---- SPKI / PKCS#8 round-trip and reject tests ----

#[test]
fn rsa_private_key_pkcs8_der_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-der");
    let der = sk.to_pkcs8_der();
    assert_eq!(der[0], 0x30);
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .read_der_as::<RsaPrivateKey>(&der)
        .unwrap();
    // PKCS#1 export is byte-deterministic for a given key, so the
    // round-tripped key re-serializes to the same PKCS#1 bytes.
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());

    // Functional: the round-tripped key still signs.
    let sig = parsed.sign_pkcs1v15::<Sha256>(b"via pkcs8").unwrap();
    sk.public_key()
        .verify_pkcs1v15::<Sha256>(b"via pkcs8", crate::signature::Signature(&sig))
        .unwrap();
}

#[test]
fn rsa_private_key_pkcs8_pem_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-pem");
    let pem = sk.to_pkcs8_pem();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(pem.trim_end().ends_with("-----END PRIVATE KEY-----"));
    let parsed = crate::keys::PrivateKeyReadOptions::new()
        .pem_format(crate::keys::PrivateFormat::Pkcs8)
        .read_pem_as::<RsaPrivateKey>(&pem)
        .unwrap();
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());
}

/// Full encrypted-PKCS#8 round trip on a real RSA key: encrypt to PEM
/// with PBES2 (AES-256-GCM + PBKDF2-HMAC-SHA256), parse back, and
/// verify the recovered key signs identically.
#[test]
fn rsa_encrypted_pkcs8_pem_roundtrip() {
    let sk = gen_small_key(b"rsa-pkcs8-pem-enc");
    let mut rng = crate::test_util::drbg(b"pbes2-enc", b"nonce");
    let params = crate::keys::pbes2::Pbes2Params::new(
        crate::keys::pbes2::Prf::Sha256,
        10_000,
        crate::keys::pbes2::CipherChoice::Aes256Gcm,
        16,
    )
    .unwrap();
    let pem = sk
        .to_pkcs8_pem_encrypted(crate::kdf::Password(b"swordfish"), &params, &mut rng)
        .unwrap();
    assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
    assert!(
        pem.trim_end()
            .ends_with("-----END ENCRYPTED PRIVATE KEY-----")
    );

    let parsed = crate::keys::PrivateKeyReadOptions::encrypted(crate::kdf::Password(b"swordfish"))
        .read_pem_as::<RsaPrivateKey>(&pem)
        .unwrap();
    // PKCS#1 export is byte-deterministic, so the re-serialized keys
    // must match exactly.
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());

    assert!(matches!(
        crate::keys::PrivateKeyReadOptions::encrypted(crate::kdf::Password(b"wrong"))
            .read_pem_as::<RsaPrivateKey>(&pem),
        Err(crate::keys::PrivateKeyError::Decryption(
            crate::keys::pbes2::Error::Decryption
        ))
    ));

    // Functional: the round-tripped key still signs and verifies.
    let sig = parsed
        .sign_pkcs1v15::<Sha256>(b"via encrypted pkcs8")
        .unwrap();
    sk.public_key()
        .verify_pkcs1v15::<Sha256>(b"via encrypted pkcs8", crate::signature::Signature(&sig))
        .unwrap();
}

/// Same round trip via AES-256-CBC (PKCS#7 padded), the other PBES2
/// cipher we support.
#[test]
fn rsa_encrypted_pkcs8_der_roundtrip_cbc() {
    let sk = gen_small_key(b"rsa-pkcs8-der-cbc");
    let mut rng = crate::test_util::drbg(b"pbes2-cbc", b"nonce");
    let params = crate::keys::pbes2::Pbes2Params::new(
        crate::keys::pbes2::Prf::Sha512,
        10_000,
        crate::keys::pbes2::CipherChoice::Aes256Cbc,
        16,
    )
    .unwrap();
    let der = sk
        .to_pkcs8_der_encrypted(crate::kdf::Password(b"pass"), &params, &mut rng)
        .unwrap();
    let parsed = crate::keys::PrivateKeyReadOptions::encrypted(crate::kdf::Password(b"pass"))
        .read_der_as::<RsaPrivateKey>(&der)
        .unwrap();
    assert_eq!(*parsed.to_pkcs1_der(), *sk.to_pkcs1_der());
    use crate::keys::pbes2;
    assert_eq!(
        crate::keys::PrivateKeyReadOptions::encrypted(crate::kdf::Password(b"wrong"))
            .read_der_as::<RsaPrivateKey>(&der)
            .err(),
        Some(crate::keys::PrivateKeyError::Decryption(
            pbes2::Error::Decryption
        ))
    );
    assert_eq!(
        crate::keys::PrivateKeyReadOptions::encrypted(crate::kdf::Password(b"pass"))
            .read_der_as::<RsaPrivateKey>(&sk.to_pkcs8_der())
            .err(),
        Some(crate::keys::PrivateKeyError::EncryptionRequired)
    );
}

/// Oversized "primes" are rejected before any multiplication: a crafted
/// PKCS#1 blob carrying megabyte-wide `p`/`q` (or extra primes) used to
/// run the schoolbook product quadratically (~12 s for 2 MB) before the
/// `prod == n` comparison failed.
#[test]
fn from_pkcs1_der_rejects_oversized_primes_before_multiplication() {
    use crate::der::{encode_integer, encode_sequence};
    let sk = gen_small_key(b"rsa-pkcs1-oversized");
    let be = |v: &BoxedUint| v.minimal_be_bytes();
    // A 1 MiB odd integer: harmless to build, several seconds to square
    // with the schoolbook product.
    let mut huge = alloc::vec![0x5au8; 1024 * 1024];
    *huge.last_mut().unwrap() |= 1;
    let small = be(&BoxedUint::from_u64(3));
    let build = |p: &[u8], q: &[u8], d: &[u8]| {
        encode_sequence(
            &[
                encode_integer(&[0]),
                encode_integer(&be(sk.modulus())),
                encode_integer(&be(sk.public.exponent())),
                encode_integer(d),
                encode_integer(p),
                encode_integer(q),
                encode_integer(&small),
                encode_integer(&small),
                encode_integer(&small),
            ]
            .concat(),
        )
    };
    let before = crate::bignum::multiplications();
    for der in [
        build(&huge, &huge, &be(sk.d.arithmetic())),
        build(
            &be(sk.crt.p.value.arithmetic()),
            &huge,
            &be(sk.d.arithmetic()),
        ),
        build(
            &be(sk.crt.p.value.arithmetic()),
            &be(sk.crt.q.value.arithmetic()),
            &huge,
        ),
    ] {
        assert!(matches!(
            RsaPrivateKey::from_pkcs1_der_with_sizes(&der, ModulusSizes::SUPPORTED),
            Err(Error::InvalidKey(crate::rsa::KeyFault::ComponentWidth))
        ));
    }
    // The component-level guard (also reached via `from_crt_components`):
    // a prime wider than `n`, and primes each narrower than `n` whose bit
    // lengths cannot multiply to `n`.
    let n = sk.modulus();
    let wide = BoxedUint::from_be_bytes(&huge);
    assert!(validate_private_components(n, &[&wide, sk.crt.q.value.arithmetic()]).is_err());
    let mut half = n.shr_bits(1);
    if !half.is_odd() {
        half = half.add(&BoxedUint::from_u64(1));
    }
    assert!(validate_private_components(n, &[&half, &half]).is_err());
    assert!(
        RsaPrivateKey::from_crt_components(
            PrivateComponents {
                n: n.clone(),
                e: sk.public.exponent().clone(),
                d: sk.d.clone(),
                factors: Factors {
                    p: wide.clone().into_secret(),
                    q: wide.into_secret(),
                    others: vec![]
                }
            },
            SuppliedCrt {
                dp: BoxedUint::from_u64(3).into_secret(),
                dq: BoxedUint::from_u64(3).into_secret(),
                qinv: BoxedUint::from_u64(3).into_secret(),
                others: vec![]
            },
            ModulusSizes::SUPPORTED
        )
        .is_err()
    );
    assert_eq!(crate::bignum::multiplications(), before);
    assert!(
        validate_private_components(
            n,
            &[sk.crt.p.value.arithmetic(), sk.crt.q.value.arithmetic()]
        )
        .is_ok()
    );
    assert!(crate::bignum::multiplications() > before);
}
