//! Mutate the binary container directly as well as arbitrary armor. Only
//! supply the fixture passphrase when the KDF header still costs one round.
use straumr_base::wipe::Zeroizing;
use straumr_crypto::der::{PemLabel, pem_encode};
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::{
    key_file::{Error, PrivateKey, decode},
    settings::Passphrase,
};

// embedded: seed the decoder with the SSH crate's valid P-384 key.
const EC: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/p384");
// embedded: seed the decoder with the SSH crate's valid RSA key.
const RSA: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/rsa");
// embedded: reuse the SSH crate's encrypted fixture and its known KDF cost.
const LOCKED: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/protected");

fn binary(file: &[u8]) -> Vec<u8> {
    PemLabel::OpensshPrivateKey
        .decode_secret_document(str::from_utf8(file).unwrap())
        .unwrap()
        .to_vec()
}

fn run(input: &[u8], marks: &mut Marks) {
    let armored;
    let mut pass = None;
    let file = if input.starts_with(b"openssh-key-v1\0") {
        // Through the salt length, then the rounds field after the 16-byte salt.
        if input.get(..47) == binary(LOCKED).get(..47)
            && input.get(63..67) == Some(&1u32.to_be_bytes())
        {
            pass = Some(Passphrase(Zeroizing::new(b"SECRET-PASS".to_vec())));
        }
        armored = pem_encode(PemLabel::OpensshPrivateKey, input);
        armored.as_bytes()
    } else {
        input
    };
    let protected = pass.is_some();
    match decode(file, pass) {
        Ok(key) => {
            if protected {
                assert_eq!(decode(file, None).unwrap_err(), Error::PassphraseRequired);
                marks.reached("unlocked");
            }
            assert_eq!(format!("{key:?}"), "PrivateKey([redacted])");
            match key {
                PrivateKey::P384(k) => {
                    assert_eq!(k.public_key().to_sec1().len(), 97);
                    marks.reached("p384");
                }
                PrivateKey::Rsa(k) => {
                    assert_eq!(k.factor_count(), 2);
                    assert!(k.public_key().modulus_bits() >= 3072);
                    marks.reached("rsa");
                }
            }
            let mut extra = file.to_vec();
            extra.push(0);
            assert!(decode(&extra, None).is_err());
        }
        Err(Error::PassphraseRequired) => marks.reached("locked"),
        Err(Error::WrongPassphraseOrCorruptKey) => marks.reached("corrupt"),
        Err(_) => {}
    }
}

pub const TARGETS: &[Target] = &[Target {
    name: "ssh_key_file",
    run,
    words: &[
        b"openssh-key-v1\0",
        b"none",
        b"bcrypt",
        b"aes256-ctr",
        b"ssh-rsa",
        b"ecdsa-sha2-nistp384",
        b"nistp384",
    ],
    seeds: || {
        let mut bad = binary(LOCKED);
        *bad.last_mut().unwrap() ^= 1;
        vec![
            Seed::new("plain", binary(EC), &["p384"]),
            Seed::new("two primes", binary(RSA), &["rsa"]),
            Seed::new("missing passphrase", LOCKED, &["locked"]),
            Seed::new("protected", binary(LOCKED), &["p384", "unlocked"]),
            Seed::new("damaged", bad, &["corrupt"]),
        ]
    },
    mutate: None,
}];
