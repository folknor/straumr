//! Keys, and the other small objects that go with them: public ones as a peer sends them,
//! private ones as a file has them, and those in an envelope with a password.

use std::sync::LazyLock;

use straumr_crypto::{
    algorithm_oid as id,
    cipher::{AeadKey, SealNonce},
    der::{
        AlgorithmIdentifier, algorithm_identifier, encode_integer, encode_octet_string,
        encode_sequence, pem_encode,
    },
    ec::{
        CurveId, EcPublicKey, EcdhPublicKey, EcdsaPrivateKey, EcdsaSignature, P256,
        X25519PrivateKey,
    },
    hash::{HashId, Sha256, Sha512, sha256},
    jose::Ps256Signer,
    kdf::{Salt, pbkdf2_array},
    keys::{
        AnyPrivateKey, AnyPublicKey, PrivateKeyReadOptions, PssRestriction,
        pbes2::{self, Pbes2Limits},
    },
    mldsa::{self, ParameterSet},
    rsa::{ModulusSizes, PssParams, RsaPrivateKey, RsaPublicKey},
};
use straumr_fuzz_engine::{Marks, Rng, Seed, Target};
use straumr_pki::x509::{CtLog, SignatureAlgorithmIdentifier};

use crate::{
    der::WORDS as DER_WORDS,
    fixtures::{self, KEYS, PASSWORD},
    tree,
};

pub const TARGETS: &[Target] = &[
    Target {
        name: "keys",
        run: public_keys,
        words: DER_WORDS,
        seeds: public_seeds,
        mutate: Some(|input, other, rng| tree::mutate(input, other, DER_WORDS, rng)),
    },
    Target {
        name: "private_keys",
        run: private_keys,
        words: DER_WORDS,
        seeds: private_seeds,
        mutate: Some(|input, other, rng| tree::mutate(input, other, DER_WORDS, rng)),
    },
    Target {
        name: "pbes2",
        run: encrypted_keys,
        words: DER_WORDS,
        seeds: envelopes,
        mutate: Some(mutate_envelope),
    },
];

/// It takes keys of any size, and whether one is good enough is not asked here.
const ANY_SIZE: ModulusSizes = ModulusSizes::SUPPORTED;

fn mldsa_key() -> mldsa::MlDsaPrivateKey {
    mldsa::MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[9; 32])
}

fn public_seeds() -> Vec<Seed> {
    let keys = &*KEYS;
    let small = keys.rsa512.public_key();
    let large = keys.rsa2048.public_key();
    let restricted = PssRestriction::Restricted(PssParams::for_hash(HashId::Sha256).minimum());
    let point = keys.leaf.public_key();
    let signature = keys.leaf.sign_natural(b"m").unwrap();
    let mut seeds = vec![
        Seed::new(
            "explicit P-256",
            fixtures::EXPLICIT_P256,
            &["curve", "explicit"],
        ),
        Seed::new(
            "named P-384",
            CurveId::P384.to_ec_parameters_der(),
            &["curve"],
        ),
        Seed::new("point", point.to_sec1(), &["point"]),
        Seed::new("signature", signature.to_der(), &["signature"]),
        Seed::new(
            "algorithm",
            algorithm_identifier(
                id::ECDSA_WITH_SHA256,
                straumr_crypto::der::Parameters::Absent,
            ),
            &["algorithm"],
        ),
        Seed::new(
            "compressed",
            point.compressed_spki_der(),
            &["ec", "default"],
        ),
        Seed::new("PKCS#1 RSA-512", small.to_pkcs1_der(), &["pkcs1"]),
        Seed::new(
            "PKCS#1 RSA-2048",
            large.to_pkcs1_der(),
            &["pkcs1", "pkcs1 default"],
        ),
    ];
    let spkis: [(_, _, &[&str]); 6] = [
        ("RSA-512", AnyPublicKey::Rsa(small.clone()), &["rsa"]),
        (
            "RSA-2048",
            AnyPublicKey::Rsa(large.clone()),
            &["rsa", "default", "log"],
        ),
        (
            "RSA-PSS",
            AnyPublicKey::RsaPss(large.clone(), restricted),
            &["pss", "default"],
        ),
        (
            "P-256",
            fixtures::public(&keys.leaf),
            &["ec", "default", "log"],
        ),
        (
            "X25519",
            AnyPublicKey::X25519(X25519PrivateKey::from_bytes(&[42; 32]).public_key()),
            &["x25519", "default"],
        ),
        (
            "ML-DSA-44",
            AnyPublicKey::MlDsa(mldsa_key().public_key().clone()),
            &["mldsa", "default"],
        ),
    ];
    seeds.extend(
        spkis
            .into_iter()
            .map(|(name, key, reaches)| Seed::new(name, key.to_spki_der(), reaches)),
    );
    seeds
}

/// Everything about keys that comes from somebody else in the open.
pub fn public_keys(data: &[u8], marks: &mut Marks) {
    let read = AnyPublicKey::from_spki_der_with_rsa_sizes(data, ANY_SIZE);
    let mldsa = mldsa::MlDsaPublicKey::from_spki_der(data);
    assert_eq!(mldsa.is_ok(), matches!(read, Ok(AnyPublicKey::MlDsa(_))));
    let default = AnyPublicKey::from_spki_der(data);
    if let Ok(key) = &read {
        let der = key.to_spki_der();
        let pem = AnyPublicKey::from_spki_pem_with_rsa_sizes(&key.to_spki_pem(), ANY_SIZE);
        for again in [
            AnyPublicKey::from_spki_der_with_rsa_sizes(&der, ANY_SIZE),
            pem,
        ] {
            assert_eq!(again.map(|key| key.to_spki_der()), Ok(der.clone()));
        }
        marks.reached(match key {
            AnyPublicKey::Rsa(_) => "rsa",
            AnyPublicKey::RsaPss(..) => "pss",
            AnyPublicKey::Ecdsa(_) => "ec",
            AnyPublicKey::X25519(_) => "x25519",
            AnyPublicKey::MlDsa(_) => "mldsa",
        });
    }
    if let Ok(key) = &default {
        // It asks for more.
        let der = key.to_spki_der();
        assert_eq!(read.map(|key| key.to_spki_der()), Ok(der.clone()));
        let pem = AnyPublicKey::from_spki_pem(&key.to_spki_pem());
        assert_eq!(pem.map(|key| key.to_spki_der()), Ok(der));
        marks.reached("default");
    }
    if let Ok(log) = CtLog::from_spki_der(data) {
        // It goes by a hash of the encoding, so there may only be one.
        assert_eq!(default.map(|key| key.to_spki_der()).as_deref(), Ok(data));
        assert_eq!(*log.log_id().as_bytes(), sha256(data));
        marks.reached("log");
    }

    if let Ok(key) = RsaPublicKey::from_pkcs1_der_with_sizes(data, ANY_SIZE) {
        assert_eq!(key.to_pkcs1_der(), data);
        let pem = key.to_pkcs1_pem();
        let again = RsaPublicKey::from_pkcs1_pem_with_sizes(&pem, ANY_SIZE);
        assert_eq!(again.map(|key| key.to_pkcs1_der()).as_deref(), Ok(data));
        marks.reached("pkcs1");
        let default = RsaPublicKey::from_pkcs1_der(data);
        let again = RsaPublicKey::from_pkcs1_pem(&pem);
        assert_eq!(default.is_ok(), again.is_ok());
        if let (Ok(key), Ok(again)) = (default, again) {
            assert_eq!(key.to_pkcs1_der(), data);
            assert_eq!(again.to_pkcs1_der(), data);
            marks.reached("pkcs1 default");
        }
    } else {
        assert!(RsaPublicKey::from_pkcs1_der(data).is_err());
    }

    if let Ok(algorithm) = SignatureAlgorithmIdentifier::from_der(data) {
        let frame = AlgorithmIdentifier::from_der(data).expect("it checks less");
        assert_eq!(algorithm.oid(), frame.oid());
        assert_eq!(
            straumr_crypto::der::DerElement::from_der(data)
                .unwrap()
                .encoded(),
            data
        );
        marks.reached("algorithm");
    }
    if let Ok(signature) = EcdsaSignature::from_der(data, CurveId::P256) {
        assert_eq!(signature.to_der(), data);
        marks.reached("signature");
    }
    if let Ok(curve) = CurveId::from_ec_parameters_der(
        straumr_crypto::ec::EcParameterFormat::NamedOrExplicit,
        data,
    ) {
        let named = curve.to_ec_parameters_der();
        assert_eq!(
            CurveId::from_ec_parameters_der(
                straumr_crypto::ec::EcParameterFormat::NamedOrExplicit,
                &named
            ),
            Ok(curve)
        );
        marks.reached("curve");
        if named != data {
            marks.reached("explicit");
        }
    }
    let parsed = EcPublicKey::from_sec1(CurveId::P256, data);
    let strict = EcPublicKey::from_uncompressed_sec1(CurveId::P256, data);
    let share = EcdhPublicKey::<P256>::from_uncompressed_sec1(data);
    assert_eq!(
        share.map(|p| p.to_sec1()),
        strict.as_ref().map(EcPublicKey::to_sec1).map_err(|e| *e)
    );
    assert_eq!(
        strict.ok().map(|p| p.to_sec1()),
        parsed
            .as_ref()
            .ok()
            .map(EcPublicKey::to_sec1)
            .filter(|p| p == data)
    );
    if let Ok(point) = parsed {
        let whole = point.to_sec1();
        assert_eq!(whole[1..data.len().min(33)], data[1..data.len().min(33)]);
        assert!(data == whole || data.len() == 33);
        let strict = EcPublicKey::from_uncompressed_sec1(CurveId::P256, &whole);
        assert_eq!(strict.map(|p| p.to_sec1()), Ok(whole.clone()));
        let again = EcPublicKey::from_sec1(CurveId::P256, &whole);
        assert_eq!(again.map(|point| point.to_sec1()), Ok(whole));
        marks.reached("point");
    }
}

fn private_seeds() -> Vec<Seed> {
    let keys = &*KEYS;
    vec![
        Seed::new("P-256", keys.leaf.to_pkcs8_der().to_vec(), &["ec"]),
        Seed::new(
            "X25519",
            X25519PrivateKey::from_bytes(&[42; 32])
                .to_pkcs8_der()
                .to_vec(),
            &["x25519"],
        ),
        Seed::new("ML-DSA-44", mldsa_key().to_pkcs8_der().to_vec(), &["mldsa"]),
        Seed::new("RSA-512", keys.rsa512.to_pkcs8_der().to_vec(), &["rsa"]),
        Seed::new(
            "RSA-2048",
            keys.rsa2048.to_pkcs8_der().to_vec(),
            &["rsa", "rsa default", "jose"],
        ),
        Seed::new("SEC 1", keys.leaf.to_sec1_der().to_vec(), &["sec1"]),
        Seed::new(
            "PKCS#1 RSA-512",
            keys.rsa512.to_pkcs1_der().to_vec(),
            &["pkcs1"],
        ),
        Seed::new(
            "PKCS#1 RSA-2048",
            keys.rsa2048.to_pkcs1_der().to_vec(),
            &["pkcs1", "pkcs1 default", "jose"],
        ),
    ]
}

fn pkcs8(key: &AnyPrivateKey) -> Vec<u8> {
    key.to_pkcs8_der().to_vec()
}

/// Without a password.
fn any_key(der: &[u8]) -> Option<Vec<u8>> {
    let options = PrivateKeyReadOptions::new().rsa_sizes(ANY_SIZE);
    let key = options.read_der(der).ok()?.key;
    Some(pkcs8(&key))
}

/// Keys as they are in a file. The reader that finds out the kind takes what the reader of
/// that kind takes, and nothing else.
fn private_keys(data: &[u8], marks: &mut Marks) {
    let options = PrivateKeyReadOptions::new().rsa_sizes(ANY_SIZE);
    let any = options.read_der(data).map(|loaded| loaded.key).ok();
    let is = |kind: fn(&AnyPrivateKey) -> bool| any.as_ref().is_some_and(kind);
    let rsa = PrivateKeyReadOptions::new()
        .rsa_sizes(ANY_SIZE)
        .read_der_as::<RsaPrivateKey>(data);
    assert_eq!(rsa.is_ok(), is(|key| matches!(key, AnyPrivateKey::Rsa(_))));
    let ec = PrivateKeyReadOptions::new().read_der_as::<EcdsaPrivateKey>(data);
    assert_eq!(ec.is_ok(), is(|key| matches!(key, AnyPrivateKey::Ecdsa(_))));
    let x25519 = PrivateKeyReadOptions::new().read_der_as::<X25519PrivateKey>(data);
    assert_eq!(
        x25519.is_ok(),
        is(|key| matches!(key, AnyPrivateKey::X25519(_)))
    );
    let mldsa = PrivateKeyReadOptions::new().read_der_as::<mldsa::MlDsaPrivateKey>(data);
    assert_eq!(
        mldsa.is_ok(),
        is(|key| matches!(key, AnyPrivateKey::MlDsa(_)))
    );

    if let Some(any) = any {
        let der = any.to_pkcs8_der();
        assert_eq!(any_key(&der).as_deref(), Some(&der[..]));
        let pem = any.to_pkcs8_pem();
        let again = options.read_pem(&pem).unwrap().key;
        assert!(*again.to_pkcs8_der() == *der);
        let pem = pem_encode(straumr_crypto::der::PemLabel::PrivateKey, data);
        let again = options.read_pem(&pem).unwrap().key;
        assert!(*again.to_pkcs8_der() == *der);
        let (typed, again, mark) = match any {
            AnyPrivateKey::Rsa(_) => (
                rsa.unwrap().to_pkcs8_der(),
                PrivateKeyReadOptions::new()
                    .rsa_sizes(ANY_SIZE)
                    .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
                    .read_pem_as::<RsaPrivateKey>(&pem)
                    .unwrap()
                    .to_pkcs8_der(),
                "rsa",
            ),
            AnyPrivateKey::Ecdsa(_) => (
                ec.unwrap().to_pkcs8_der(),
                PrivateKeyReadOptions::new()
                    .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
                    .read_pem_as::<EcdsaPrivateKey>(&pem)
                    .unwrap()
                    .to_pkcs8_der(),
                "ec",
            ),
            AnyPrivateKey::X25519(_) => (
                x25519.unwrap().to_pkcs8_der(),
                PrivateKeyReadOptions::new()
                    .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
                    .read_pem_as::<X25519PrivateKey>(&pem)
                    .unwrap()
                    .to_pkcs8_der(),
                "x25519",
            ),
            AnyPrivateKey::MlDsa(_) => (
                mldsa.unwrap().to_pkcs8_der(),
                PrivateKeyReadOptions::new()
                    .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
                    .read_pem_as::<mldsa::MlDsaPrivateKey>(&pem)
                    .unwrap()
                    .to_pkcs8_der(),
                "mldsa",
            ),
        };
        assert!(*typed == *der && *again == *der);
        marks.reached(mark);

        let default = PrivateKeyReadOptions::new().read_der_as::<RsaPrivateKey>(data);
        let again = PrivateKeyReadOptions::new()
            .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
            .read_pem_as::<RsaPrivateKey>(&pem);
        assert_eq!(default.is_ok(), again.is_ok());
        if let (Ok(key), Ok(again)) = (default, again) {
            assert!(*key.to_pkcs8_der() == *der && *again.to_pkcs8_der() == *der);
            marks.reached("rsa default");
        }
        signer(Ps256Signer::from_pkcs8_der(data).ok(), &pem, marks);
    }

    if let Ok(key) = EcdsaPrivateKey::from_sec1_der(data) {
        let der = key.to_sec1_der();
        let pem = key.to_sec1_pem();
        let again = PrivateKeyReadOptions::new()
            .pem_format(straumr_crypto::keys::PrivateFormat::Sec1)
            .read_pem_as::<EcdsaPrivateKey>(&pem);
        assert_eq!(*again.unwrap().to_sec1_der(), *der);
        let any = options.read_pem(&pem).unwrap().key;
        assert!(matches!(any, AnyPrivateKey::Ecdsa(_)));
        marks.reached("sec1");
    }

    let default = RsaPrivateKey::from_pkcs1_der(data);
    if let Ok(key) = RsaPrivateKey::from_pkcs1_der_with_sizes(data, ANY_SIZE) {
        let der = key.to_pkcs1_der();
        let pem = key.to_pkcs1_pem();
        let again = PrivateKeyReadOptions::new()
            .rsa_sizes(ANY_SIZE)
            .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
            .read_pem_as::<RsaPrivateKey>(&pem);
        assert_eq!(*again.unwrap().to_pkcs1_der(), *der);
        let any = options.read_pem(&pem).unwrap().key;
        assert!(matches!(any, AnyPrivateKey::Rsa(_)));
        marks.reached("pkcs1");
        let again = PrivateKeyReadOptions::new()
            .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
            .read_pem_as::<RsaPrivateKey>(&pem);
        assert_eq!(default.is_ok(), again.is_ok());
        if let (Ok(key), Ok(again)) = (default, again) {
            assert!(*key.to_pkcs1_der() == *der && *again.to_pkcs1_der() == *der);
            marks.reached("pkcs1 default");
        }
        let pkcs8 = key.to_pkcs8_der();
        signer(Ps256Signer::from_pkcs8_der(&pkcs8).ok(), &pem, marks);
    } else {
        assert!(default.is_err());
    }
}

/// The signer of tokens takes a key from DER if and only if it does from PEM.
fn signer(der: Option<Ps256Signer>, pem: &str, marks: &mut Marks) {
    let public = |signer: Ps256Signer| signer.public_key().to_pkcs1_der();
    let pem = Ps256Signer::from_pem(pem).ok().map(public);
    assert_eq!(der.map(public), pem);
    if pem.is_some() {
        marks.reached("jose");
    }
}

/// Envelopes here ask for next to no work, or there would be a handful of runs in a second.
const LIMITS: Pbes2Limits = match Pbes2Limits::new(
    1,
    1..=4096,
    straumr_crypto::keys::pbes2::CipherPolicy::GcmAndCbc,
) {
    Ok(limits) => limits,
    Err(_) => panic!("invalid fuzz limits"),
};

/// What is in the envelope, if this password opens it.
fn unsealed(der: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    let plain =
        pbes2::decrypt_with_limits(der, straumr_crypto::kdf::Password(password), &LIMITS).ok()?;
    Some(plain.to_vec())
}

/// Each envelope with what is in it.
struct Known {
    name: &'static str,
    envelope: Vec<u8>,
    plain: Vec<u8>,
    reaches: &'static [&'static str],
}

static KNOWN: LazyLock<Vec<Known>> = LazyLock::new(|| {
    let mut rng = Rng::from_seed(1);
    let mut own = |name, plain: Vec<u8>, iterations, reaches| Known {
        name,
        envelope: seal(&plain, iterations, &mut rng),
        plain,
        reaches,
    };
    let keys = &*KEYS;
    let mut known = vec![
        own(
            "P-256, a single iteration",
            keys.leaf.to_pkcs8_der().to_vec(),
            1,
            &["opened", "key", "known"],
        ),
        own(
            "RSA-512",
            keys.rsa512.to_pkcs8_der().to_vec(),
            1000,
            &["opened", "key", "known", "default", "rsa"],
        ),
        own(
            "RSA-2048",
            keys.rsa2048.to_pkcs8_der().to_vec(),
            1000,
            &["opened", "key", "known", "default", "rsa", "rsa default"],
        ),
        own(
            "no key",
            b"something else".to_vec(),
            2,
            &["opened", "known"],
        ),
    ];
    let (envelope, plain) = fixtures::openssl_envelope();
    known.push(Known {
        name: "OpenSSL's P-256",
        envelope,
        plain,
        reaches: &["opened", "key", "known", "default", "ec"],
    });
    known
});

fn envelopes() -> Vec<Seed> {
    KNOWN
        .iter()
        .map(|known| Seed::new(known.name, &known.envelope[..], known.reaches))
        .collect()
}

/// An encrypted key, with the password. What comes out of the envelope is a key if and only if
/// it is one without the envelope, and then the same one.
fn encrypted_keys(data: &[u8], marks: &mut Marks) {
    let options = PrivateKeyReadOptions::new()
        .password(straumr_crypto::kdf::Password(PASSWORD))
        .limits(LIMITS)
        .rsa_sizes(ANY_SIZE);
    let loaded = options.read_der(data).map(|loaded| loaded.key).ok();
    let key = loaded.as_ref().map(pkcs8);
    let Some(plain) = unsealed(data, PASSWORD) else {
        // It can be a key in the open, for which nobody needs a password.
        assert_eq!(key, any_key(data));
        return;
    };
    assert_ne!(unsealed(data, b"haddock").as_ref(), Some(&plain));
    marks.reached("opened");
    if let Some(known) = KNOWN.iter().find(|known| known.envelope == data) {
        assert_eq!(plain, known.plain);
        marks.reached("known");
    }
    let expected = any_key(&plain);
    assert_eq!(key, expected);
    if key.is_some() {
        marks.reached("key");
    }

    if let Some(key) = &expected {
        let required = PrivateKeyReadOptions::encrypted(straumr_crypto::kdf::Password(PASSWORD))
            .limits(LIMITS);
        match loaded.unwrap() {
            AnyPrivateKey::X25519(_) => {
                let typed = required.read_der_as::<X25519PrivateKey>(data).unwrap();
                assert_eq!(typed.to_pkcs8_der().as_ref(), key.as_slice());
            }
            AnyPrivateKey::MlDsa(_) => {
                let typed = required
                    .read_der_as::<mldsa::MlDsaPrivateKey>(data)
                    .unwrap();
                assert_eq!(typed.to_pkcs8_der().as_ref(), key.as_slice());
            }
            AnyPrivateKey::Rsa(_) | AnyPrivateKey::Ecdsa(_) => {}
        }
    }

    // These have limits of their own, by which many of the envelopes ask for too little. One
    // that asks for too much for a run of the fuzzer has not come this far.
    let Ok(by_default) = pbes2::decrypt(data, straumr_crypto::kdf::Password(PASSWORD)) else {
        return;
    };
    assert_eq!(*by_default, plain);
    let pem = pem_encode(straumr_crypto::der::PemLabel::EncryptedPrivateKey, data);
    let by_pem = pbes2::decrypt_pem(&pem, straumr_crypto::kdf::Password(PASSWORD)).unwrap();
    assert_eq!(*by_pem, plain);
    let again = options.read_pem(&pem).map(|loaded| loaded.key).ok();
    assert_eq!(again.as_ref().map(pkcs8), expected);
    marks.reached("default");

    let ec = PrivateKeyReadOptions::encrypted(straumr_crypto::kdf::Password(PASSWORD))
        .read_der_as::<EcdsaPrivateKey>(data);
    assert_eq!(
        ec.is_ok(),
        PrivateKeyReadOptions::new()
            .read_der_as::<EcdsaPrivateKey>(&plain)
            .is_ok()
    );
    if let Ok(ec) = ec {
        assert_eq!(Some(ec.to_pkcs8_der().to_vec()), expected);
        marks.reached("ec");
    }
    let rsa = PrivateKeyReadOptions::encrypted(straumr_crypto::kdf::Password(PASSWORD))
        .rsa_sizes(ANY_SIZE)
        .read_der_as::<RsaPrivateKey>(data)
        .ok();
    let open = PrivateKeyReadOptions::new()
        .rsa_sizes(ANY_SIZE)
        .read_der_as::<RsaPrivateKey>(&plain);
    assert_eq!(rsa.is_some(), open.is_ok());
    let default = PrivateKeyReadOptions::encrypted(straumr_crypto::kdf::Password(PASSWORD))
        .read_der_as::<RsaPrivateKey>(data)
        .ok();
    let open = PrivateKeyReadOptions::new().read_der_as::<RsaPrivateKey>(&plain);
    assert_eq!(default.is_some(), open.is_ok());
    for (key, mark) in [(rsa, "rsa"), (default, "rsa default")] {
        if let Some(key) = key {
            assert_eq!(Some(key.to_pkcs8_der().to_vec()), expected);
            marks.reached(mark);
        }
    }
}

/// An envelope with next to no protection, which [`pbes2::encrypt`] refuses to write. It has
/// GCM and either hash, and says how long the key is or not.
fn seal(plain: &[u8], iterations: u32, rng: &mut Rng) -> Vec<u8> {
    let salt: Vec<u8> = (0..8 + rng.below(9)).map(|_| rng.byte()).collect();
    let nonce = [(); 12].map(|()| rng.byte());
    let mut key = straumr_base::wipe::Zeroizing::new([0; 32]);
    let count = core::num::NonZeroU32::new(iterations).expect("positive iterations");
    let hash = if rng.below(2) == 0 {
        pbkdf2_array::<Sha256, 32>(
            straumr_crypto::kdf::Password(PASSWORD),
            Salt(&salt),
            count,
            &mut key,
        );
        id::HMAC_WITH_SHA256
    } else {
        pbkdf2_array::<Sha512, 32>(
            straumr_crypto::kdf::Password(PASSWORD),
            Salt(&salt),
            count,
            &mut key,
        );
        id::HMAC_WITH_SHA512
    };
    let mut sealed = plain.to_vec();
    let tag = AeadKey::aes_256_gcm(key)
        .seal_once(SealNonce(nonce), &[], &mut sealed)
        .expect("a short key");
    sealed.extend(tag.0);

    let mut kdf = [
        encode_octet_string(&salt),
        encode_integer(&iterations.to_be_bytes()),
    ]
    .concat();
    if rng.below(2) == 0 {
        kdf.extend(encode_integer(&[32]));
    }
    kdf.extend(algorithm_identifier(
        hash,
        straumr_crypto::der::Parameters::Null,
    ));
    let kdf = algorithm_identifier(
        id::PBKDF2,
        straumr_crypto::der::Parameters::element(&encode_sequence(&kdf))
            .expect("one encoded parameter"),
    );
    let cipher = [encode_octet_string(&nonce), encode_integer(&[16])].concat();
    let cipher = algorithm_identifier(
        id::AES256_GCM,
        straumr_crypto::der::Parameters::element(&encode_sequence(&cipher))
            .expect("one encoded parameter"),
    );
    let scheme = encode_sequence(&[kdf, cipher].concat());
    let scheme = algorithm_identifier(
        id::PBES2,
        straumr_crypto::der::Parameters::element(&scheme).expect("one encoded parameter"),
    );
    encode_sequence(&[scheme, encode_octet_string(&sealed)].concat())
}

/// Mostly changes what is inside, which nothing else gets to: a change from outside only
/// makes an envelope that does not open.
fn mutate_envelope(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    if rng.below(4) != 0
        && let Some(mut plain) = unsealed(input, PASSWORD)
    {
        let other = unsealed(other, PASSWORD).unwrap_or_default();
        tree::mutate(&mut plain, &other, DER_WORDS, rng);
        // Seldom enough for the readers with limits of their own.
        let iterations = if rng.below(8) == 0 {
            1000
        } else {
            1 + u32::from(rng.byte() % 16)
        };
        *input = seal(&plain, iterations, rng);
        return;
    }
    tree::mutate(input, other, DER_WORDS, rng);
}
