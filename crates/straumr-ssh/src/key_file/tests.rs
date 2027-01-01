use super::*;
use std::error::Error as _;
use straumr_base::base64;
use straumr_crypto::hash::sha256;

const EC: &[u8] = include_bytes!("../../testdata/p384");
const RSA: &[u8] = include_bytes!("../../testdata/rsa");
const PROTECTED: &[u8] = include_bytes!("../../testdata/protected");

fn pass() -> Option<Passphrase> {
    Some(Passphrase(Zeroizing::new(b"SECRET-PASS".to_vec())))
}

fn armor(bytes: &[u8]) -> Vec<u8> {
    straumr_crypto::der::pem_encode(PemLabel::OpensshPrivateKey, bytes).into_bytes()
}

#[test]
fn openssh_fingerprints() {
    for (file, password, expected) in [
        (EC, None, "Vr96NscFo0uRLtOnBtgRdvo/6JzbSlcY/wsYgFfRSA0"),
        (
            PROTECTED,
            pass(),
            "Vr96NscFo0uRLtOnBtgRdvo/6JzbSlcY/wsYgFfRSA0",
        ),
        (RSA, None, "4ZqhR3ET5XzidQi4qAnzgKgW6sDrr9ShhcLJ03P36ag"),
    ] {
        let key = decode(file, password).unwrap();
        assert_eq!(format!("{key:?}"), "PrivateKey([redacted])");
        let mut w = wire::Writer::new(1024).unwrap();
        match key {
            PrivateKey::P384(k) => {
                w.name(P384).unwrap();
                w.name("nistp384").unwrap();
                w.string(&k.public_key().to_sec1()).unwrap();
            }
            PrivateKey::Rsa(k) => {
                w.name("ssh-rsa").unwrap();
                w.positive(&k.exponent().minimal_be_bytes()).unwrap();
                w.positive(&k.modulus().minimal_be_bytes()).unwrap();
            }
        }
        assert_eq!(
            base64::encode(&sha256(&w.finish())).trim_end_matches('='),
            expected
        );
    }
}

#[test]
fn protected_failures_are_opaque() {
    assert_eq!(
        decode(PROTECTED, None).unwrap_err(),
        Error::PassphraseRequired
    );
    let mut damaged = unarmor(PROTECTED).unwrap().to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    for err in [
        decode(
            PROTECTED,
            Some(Passphrase(Zeroizing::new(b"SECRET-WRONG".to_vec()))),
        )
        .unwrap_err(),
        decode(&armor(&damaged), pass()).unwrap_err(),
    ] {
        assert_eq!(err, Error::WrongPassphraseOrCorruptKey);
        assert!(err.source().is_none());
        assert!(!format!("{err:?} {err}").contains("SECRET"));
    }
}

#[test]
fn exact_envelope_and_private_fields() {
    let plain = unarmor(EC).unwrap().to_vec();
    // Pinned fixture offsets: magic, key count, outer point, checkint,
    // inner curve and point, scalar, comment length and padding.
    for i in [0, 38, 120, 183, 220, 275, 345, 381, 398] {
        let mut bad = plain.clone();
        bad[i] ^= 1;
        assert_eq!(
            decode(&armor(&bad), None).unwrap_err(),
            Error::MalformedKey,
            "byte {i}"
        );
    }
    let mut extra = plain.clone();
    extra.push(0);
    assert_eq!(
        decode(&armor(&extra), None).unwrap_err(),
        Error::MalformedKey
    );
    for n in 0..plain.len() {
        assert!(decode(&armor(&plain[..n]), None).is_err());
    }
    assert!(decode(&[EC, EC].concat(), None).is_err());
    assert_eq!(
        decode(&vec![0; MAX_FILE + 1], None).unwrap_err(),
        Error::CostLimit
    );
    let crlf = str::from_utf8(EC).unwrap().replace('\n', "\r\n");
    assert!(decode(crlf.as_bytes(), None).is_ok());
}

#[test]
fn no_work_before_cost_and_format_checks() {
    for (i, err) in [
        (19, Error::UnsupportedCipher),
        (33, Error::UnsupportedKdf),
        (43, Error::MalformedKey),
        (63, Error::CostLimit),
        (66, Error::MalformedKey),
    ] {
        let mut bytes = unarmor(PROTECTED).unwrap().to_vec();
        bytes[i] ^= 1;
        assert_eq!(decode(&armor(&bytes), None).unwrap_err(), err);
    }
    assert!(matches!(
        Protection::parse("none", "none", &[0]),
        Err(Error::MalformedKey)
    ));
    assert!(matches!(
        Protection::parse("none", "bcrypt", &[]),
        Err(Error::UnsupportedKdf)
    ));
    let mut options = wire::Writer::new(100).unwrap();
    options.string(&[0; MAX_SALT + 1]).unwrap();
    options.uint32(1).unwrap();
    assert!(matches!(
        Protection::parse("aes256-ctr", "bcrypt", &options.finish()),
        Err(Error::CostLimit)
    ));
}

#[test]
fn rsa_rejects_mismatched_and_inconsistent_fields() {
    let raw = unarmor(RSA).unwrap().to_vec();
    // One byte inside each of the private record's n, e, d, iqmp, p and q.
    for i in [600, 867, 980, 1300, 1500, 1700] {
        let mut changed = raw.clone();
        changed[i] ^= 1;
        assert_eq!(
            decode(&armor(&changed), None).unwrap_err(),
            Error::MalformedKey,
            "byte {i}"
        );
    }
}

#[test]
fn padding_cannot_hide_an_extra_block() {
    let mut raw = unarmor(EC).unwrap().to_vec();
    // Length of the final string, including an extra aligned block.
    raw[179..183].copy_from_slice(&224u32.to_be_bytes());
    raw.extend(3..=10);
    assert_eq!(decode(&armor(&raw), None).unwrap_err(), Error::MalformedKey);
}
