use super::*;
fn openssl_ciphertext() -> [u8; MlKem768Ciphertext::BYTES] {
    from_hex_vec(include_str!("../../../testdata/mlkem768_openssl_ct.hex"))
        .try_into()
        .unwrap_or_else(|_| panic!("wrong OpenSSL ciphertext width"))
}

/// The implicit-rejection secret `K̄ = J(z ‖ c)` against an independent
/// implementation: OpenSSL 3.6 decapsulating three tampered copies of the
/// fixture ciphertext under the `d = z = 0³²` key. The ACVP decap vectors
/// above are a trimmed slice, so this pins the reject path (the `z`
/// offset in `dk`, the SHAKE-256 framing of `z ‖ c`, and the constant-time
/// select) to a value nothing in this crate produced.
#[test]
fn implicit_rejection_matches_openssl_768() {
    let (dk, _ek) = MlKem768DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial {
        d: &[0u8; 32],
        z: &[0u8; 32],
    }));
    let ct = openssl_ciphertext();
    for (idx, mask, want) in [
        (
            0usize,
            0x01u8,
            "6cc6dea2d438a0bfcaeae72be6dab56b7ea30be846851e26b1ee0fb97010e931",
        ),
        (
            MlKem768Ciphertext::BYTES - 1,
            0x80,
            "fd02d401994e30e2b1ddabc4c411c4172ed8aec33bf9c1f379bcfec2b36659eb",
        ),
        (
            500,
            0x10,
            "69e1e5f2a24594b1bb55e13cbb6d787a062f8c5532cf0f69f5c0a6d060e947d3",
        ),
    ] {
        let mut bad = ct;
        bad[idx] ^= mask;
        equal(
            idx,
            "implicit rejection",
            &dk.decapsulate(&MlKem768Ciphertext::from_bytes(bad))[..],
            &from_hex::<32>(want),
        );
    }
}

/// ML-KEM-768 byte-compat with OpenSSL 3.5 (deterministic keygen with
/// `d = z = 0³²`). The refactor must produce identical bytes.
#[test]
fn openssl_interop_768_unchanged_after_refactor() {
    let (dk, ek) = MlKem768DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial {
        d: &[0u8; 32],
        z: &[0u8; 32],
    }));

    let e = ek.to_bytes();
    equal(
        "OpenSSL",
        "answer",
        &e[..16],
        &from_hex::<16>("254a797885c63b1440aa389c65340ef3"),
    );
    equal(
        "OpenSSL",
        "answer",
        &e[e.len() - 32..],
        &from_hex::<32>("6d3ae406763c50457d1481402aafc7e23f43f9d1d7c0af7060ac1daa9ecb0e67"),
    );

    let ct = openssl_ciphertext();
    let ss = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
    equal(
        "OpenSSL",
        "answer",
        &ss[..],
        &from_hex::<32>("2b59302b878ffc5eae9e4f5d4ddc8a73cea97ef10af90d7945b331d288683066"),
    );
}

fn acvp_seed() -> ([u8; 32], [u8; 32]) {
    let (d, z, _, _) = KEYGEN_1024
        .rows(20)
        .next()
        .unwrap()
        .keygen::<{ MlKem1024EncapsKey::BYTES }, { MlKem1024DecapsKey::BYTES }>();
    (d, z)
}

// OpenSSL 3.6.5 genpkey -algorithm ML-KEM-1024 -pkeyopt hexseed:<d||z>,
// pkeyutl -encap -pkeyopt hexikme:000102...1f, then pkeyutl -decap
// with bit zero toggled in one byte at a time, including both sides of u|v.
#[test]
fn mlkem1024_openssl_answers() {
    let (d, z) = acvp_seed();
    let (dk, ek) = MlKem1024DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial { d: &d, z: &z }));
    let (ct, k) =
        ek.encapsulate_deterministic(EncapsulationRandomness(&core::array::from_fn(|i| i as u8)));
    equal(
        "OpenSSL",
        "answer",
        &crate::hash::sha256(&ct.to_bytes()),
        &from_hex::<32>("be3db31a45790c2846c04533ba09c6615dcc5fd30f29392af567b67020bda8e0"),
    );
    equal(
        "OpenSSL",
        "answer",
        &k[..],
        &from_hex::<32>("64ee20b237ac23b0da94d7eb5942e00de8fc6993aece93cf6160507d19e04ae8"),
    );
    equal("ML-KEM", "decapsulation", &dk.decapsulate(&ct)[..], &k[..]);
    for (i, expected) in [
        (
            0,
            "a793fd612bbd69799b1d405f368aa21132df07f794d16cf65b0bda549eddea21",
        ),
        (
            500,
            "4a10dc7fcb833d13a10f47c8347ba7cedd9da996e6650a20537a2ade3bd659aa",
        ),
        (
            1407,
            "ad27714b307fb20753bb46b86510ed8ac63624f975470e0c5218138b566acdb6",
        ),
        (
            1408,
            "192d9c567a6bd9154e9f403705cef1e270b4eaa897a125092e3c1a4886df5518",
        ),
        (
            1567,
            "5386f1a7ff1e1b2034aaab4293aeeb68d810ea65a652ac9ed2f03608e8c7e1cb",
        ),
    ] {
        let mut bad = ct.to_bytes();
        bad[i] ^= 1;
        equal(
            i,
            "implicit rejection",
            &dk.decapsulate(&MlKem1024Ciphertext::from_bytes(bad))[..],
            &from_hex::<32>(expected),
        );
    }
}

#[test]
fn mlkem1024_openssl_both_directions() {
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    use std::fs;
    let scratch = straumr_test_support::Scratch::new("mlkem");
    let dir = scratch.path();
    let run = |args: &[&str]| openssl.checked(dir, args, 0);
    let (d, z) = acvp_seed();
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
    equal(
        "ML-KEM",
        "public DER",
        &fs::read(dir.join("peer.der")).unwrap(),
        &public,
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
    equal(
        "ML-KEM",
        "peer encapsulation",
        &dk.decapsulate(&ct)[..],
        &fs::read(dir.join("ss")).unwrap(),
    );
    let (ct, k) = ek.encapsulate_deterministic(EncapsulationRandomness(&[0x42; 32]));
    fs::write(dir.join("ours"), ct.to_bytes()).unwrap();
    run(&[
        "pkeyutl", "-decap", "-inkey", "key.der", "-in", "ours", "-out", "peer-ss",
    ]);
    equal(
        "ML-KEM",
        "peer decapsulation",
        &k[..],
        &fs::read(dir.join("peer-ss")).unwrap(),
    );
}
