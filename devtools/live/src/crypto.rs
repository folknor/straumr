//! Fresh keys and exchanges checked by OpenSSL on the release host.
use crate::{Evidence, Run};
use std::{fs, io, path::Path, process::Command};
use straumr_crypto::{
    keys::PrivateKeyReadOptions,
    mldsa::{MlDsaPrivateKey, MlDsaSignature, ParameterSet},
    mlkem::{
        EncapsulationRandomness, KeySeeds, MlKem1024Ciphertext, MlKem1024DecapsKey, SeedMaterial,
    },
    rng::{CryptoRng, RngCore, RngError},
    rsa::RsaPrivateKey,
};
use straumr_test_base::{Scratch, from_hex, from_hex_vec};
use straumr_test_crypto::drbg;
use straumr_test_wait::child;

pub(super) const CASES: &[(&str, Run)] = &[
    ("crypto.mldsa.openssl", || live(mldsa)),
    ("crypto.mlkem1024_openssl_both_directions", || live(mlkem)),
    ("crypto.openssl_accepts_generated_rsa_keys", || live(rsa)),
];

fn live(check: fn()) -> io::Result<Evidence> {
    let bytes = child::checked(Command::new("openssl").arg("version"), 1024);
    let version = str::from_utf8(&bytes).map_err(io::Error::other)?.trim();
    let mut parts = version
        .strip_prefix("OpenSSL ")
        .unwrap_or_default()
        .split('.');
    let mut number = || parts.next().and_then(|part| part.parse::<u32>().ok());
    if !matches!((number(), number()), (Some(major), Some(minor)) if (major,minor) >= (3,6)) {
        return Err(io::Error::other(format!(
            "expected OpenSSL 3.6 or later, got {version}"
        )));
    }
    check();
    Ok(Evidence {
        version: version.to_owned(),
        recording: None,
    })
}

fn openssl(dir: &Path, args: &[&str], max: usize) -> Vec<u8> {
    child::checked(Command::new("openssl").current_dir(dir).args(args), max)
}

// Check primes and CRT values independently, including the non-byte-aligned modulus.
fn rsa() {
    let scratch = Scratch::new("rsa-keygen");
    for bits in [2048u32, 2049, 3072] {
        let key =
            RsaPrivateKey::try_generate(bits, &mut drbg(&bits.to_le_bytes(), b"pki")).unwrap();
        assert_eq!(key.public_key().modulus_bits(), bits);
        fs::write(scratch.path().join("key.pem"), key.to_pkcs8_pem()).unwrap();
        let output = openssl(
            scratch.path(),
            &["rsa", "-in", "key.pem", "-check", "-noout"],
            1024,
        );
        let said = String::from_utf8_lossy(&output);
        assert!(said.contains("RSA key ok"), "{bits}: {said}");
    }
}

struct OneDraw(Option<[u8; 32]>);
impl CryptoRng for OneDraw {}
impl RngCore for OneDraw {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        out.copy_from_slice(&self.0.take().expect("exactly one draw"));
        Ok(())
    }
}

fn mldsa() {
    let dir = Scratch::new("mldsa");
    let run = |max, args: &[&str]| openssl(dir.path(), args, max);
    let msg = b"Straumr ML-DSA interop";
    let write = |file: &str, data: &[u8]| fs::write(dir.path().join(file), data).unwrap();
    write("msg", msg);
    for &set in ParameterSet::ALL {
        let name = match set {
            ParameterSet::MlDsa44 => "ML-DSA-44",
            ParameterSet::MlDsa65 => "ML-DSA-65",
            ParameterSet::MlDsa87 => "ML-DSA-87",
        };
        let generated = run(8192, &["genpkey", "-algorithm", name, "-outform", "DER"]);
        let imported = PrivateKeyReadOptions::new()
            .read_der_as::<MlDsaPrivateKey>(&generated)
            .unwrap();
        assert_eq!(imported.parameter_set(), set);
        for key in [
            MlDsaPrivateKey::try_generate(set, &mut drbg(b"mldsa", b"generate")).unwrap(),
            imported,
        ] {
            let pk = key.public_key();
            write("sk", &key.to_pkcs8_der());
            write("pk", &pk.to_spki_der());
            assert_eq!(
                run(
                    pk.to_spki_der().len(),
                    &[
                        "pkey", "-in", "sk", "-inform", "DER", "-pubout", "-outform", "DER"
                    ]
                ),
                pk.to_spki_der()
            );
            let args = [
                "pkeyutl", "-sign", "-rawin", "-inkey", "sk", "-keyform", "DER", "-in", "msg",
            ];
            let theirs = run(set.signature_len(), &args);
            pk.verify(msg, &MlDsaSignature::from_bytes(set, &theirs).unwrap())
                .unwrap();
            let ours = key.try_sign(&mut drbg(b"mldsa", b"sign"), msg).unwrap();
            write("sig", ours.as_bytes());
            run(
                128,
                &[
                    "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "pk", "-keyform", "DER",
                    "-in", "msg", "-sigfile", "sig",
                ],
            );
            for (opt, rnd) in [
                ("deterministic:1", [0; 32]),
                (
                    "hextest-entropy:0101010101010101010101010101010101010101010101010101010101010101",
                    [1; 32],
                ),
            ] {
                let sig = run(
                    set.signature_len(),
                    &[&args[..], &["-pkeyopt", opt]].concat(),
                );
                let mut rng = OneDraw(Some(rnd));
                assert_eq!(key.try_sign(&mut rng, msg).unwrap().into_bytes(), sig);
                assert!(rng.0.is_none());
            }
        }
    }
}

fn mlkem() {
    let scratch = Scratch::new("mlkem");
    let dir = scratch.path();
    let run = |args: &[&str]| openssl(dir, args, 0);
    // First ACVP ML-KEM-1024 key generation record.
    let d = from_hex("f3a706faf090c03db506863ab0b20bd8a1627956318e88c67eb875e8e7266009");
    let z = from_hex("35d2bc43dd1cc879f765bf2a0c5e297889dde910e57e2bb0eae417b90ab7a275");
    let (dk, ek) = MlKem1024DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial { d: &d, z: &z }));
    // Seed-only PKCS#8 and SubjectPublicKeyInfo for id-alg-ml-kem-1024.
    let mut key = from_hex_vec("3054020100300b060960864801650304040304428040");
    key.extend_from_slice(&d);
    key.extend_from_slice(&z);
    fs::write(dir.join("key.der"), key).unwrap();
    let mut public = from_hex_vec("30820632300b06096086480165030404030382062100");
    public.extend_from_slice(&ek.to_bytes());
    fs::write(dir.join("public.der"), &public).unwrap();
    run(&[
        "pkey", "-in", "key.der", "-pubout", "-outform", "DER", "-out", "peer.der",
    ]);
    assert!(
        fs::read(dir.join("peer.der")).unwrap() == public,
        "public DER"
    );
    run(&[
        "pkeyutl",
        "-encap",
        "-pubin",
        "-inkey",
        "public.der",
        "-out",
        "ct",
        "-secret",
        "ss",
    ]);
    let ct = MlKem1024Ciphertext::from_bytes(
        fs::read(dir.join("ct"))
            .unwrap()
            .try_into()
            .unwrap_or_else(|_| panic!("peer ciphertext width")),
    );
    assert!(
        dk.decapsulate(&ct)[..] == fs::read(dir.join("ss")).unwrap(),
        "peer encapsulation"
    );
    let (ct, k) = ek.encapsulate_deterministic(EncapsulationRandomness(&[0x42; 32]));
    fs::write(dir.join("ours"), ct.to_bytes()).unwrap();
    run(&[
        "pkeyutl", "-decap", "-inkey", "key.der", "-in", "ours", "-out", "peer-ss",
    ]);
    assert!(
        k[..] == fs::read(dir.join("peer-ss")).unwrap(),
        "peer decapsulation"
    );
}
