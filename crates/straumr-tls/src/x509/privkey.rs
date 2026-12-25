//! Generic PKCS#8 private-key loading - the private-key mirror of
//! [`AnyPublicKey`](super::AnyPublicKey).
//!
//! PKCS#8 `PrivateKeyInfo` (RFC 5958) is self-describing: the
//! `privateKeyAlgorithm` OID names the key type. [`AnyPrivateKey::from_pkcs8_der`]
//! reads that OID and dispatches to the concrete key type's own parser, so a
//! caller can load "whatever key is in this file" without knowing its type up
//! front. Encrypted keys (PBES2 `EncryptedPrivateKeyInfo`) are decrypted
//! transparently when a password is supplied via [`Pkcs8ReadOptions`].

use super::{Error, oid};
use crate::der::{
    Reader, pem_decode,
    pkcs8::{
        PrivateKeyInfo,
        pbes2::{self, Pbes2Limits},
    },
    tag,
};
use crate::ec::{BoxedEcdsaPrivateKey, X25519PrivateKey};
use crate::rsa::BoxedRsaPrivateKey;
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;

/// A private key loaded by [`AnyPrivateKey::from_pkcs8_der`]. Mirrors [`AnyPublicKey`](super::AnyPublicKey).
///
/// `#[non_exhaustive]`: new key algorithms are added over time. A `Debug` is
/// provided but deliberately redacts the secret key material.
#[derive(Clone)]
#[non_exhaustive]
#[expect(
    clippy::large_enum_variant,
    reason = "each key is held inline; the enum is built by the parsers and moved rarely, so boxing the largest buys nothing"
)]
pub enum AnyPrivateKey {
    /// An RSA private key (runtime-sized).
    Rsa(BoxedRsaPrivateKey),
    /// An ECDSA private key on one of the supported curves.
    Ecdsa(BoxedEcdsaPrivateKey),
    /// An X25519 key-agreement private key.
    X25519(X25519PrivateKey),
    /// An RFC 9881 ML-DSA signing key.
    MlDsa(crate::mldsa::PrivateKey),
}

impl core::fmt::Debug for AnyPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print key material.
        let kind = match self {
            AnyPrivateKey::MlDsa(_) => "MlDsa",
            AnyPrivateKey::Rsa(_) => "Rsa",
            AnyPrivateKey::Ecdsa(_) => "Ecdsa",
            AnyPrivateKey::X25519(_) => "X25519",
        };
        write!(f, "AnyPrivateKey::{kind}(<redacted>)")
    }
}

/// Options controlling how a PKCS#8 private key is read: the password used to
/// decrypt a PBES2 `EncryptedPrivateKeyInfo`, and what such an envelope may
/// ask for. Build with [`Pkcs8ReadOptions::new`] and the chained setters.
#[derive(Clone, Default)]
pub struct Pkcs8ReadOptions<'a> {
    password: Option<&'a [u8]>,
    limits: Pbes2Limits,
    rsa_policy: crate::rsa::RsaPolicy,
}

impl<'a> Pkcs8ReadOptions<'a> {
    /// Default options: no password (plaintext keys only).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the RSA key limits for plaintext and encrypted keys. Other key
    /// types ignore this setting. Defaults to [`crate::rsa::RsaPolicy::DEFAULT`].
    pub fn rsa_policy(mut self, policy: crate::rsa::RsaPolicy) -> Self {
        self.rsa_policy = policy;
        self
    }

    /// Sets the password used to decrypt an encrypted PKCS#8 key. Ignored for a
    /// plaintext key.
    pub fn password(mut self, password: &'a [u8]) -> Self {
        self.password = Some(password);
        self
    }

    /// Sets what an encrypted key may ask for, in place of
    /// [`Pbes2Limits::DEFAULT`]: more iterations, say, or no CBC, which whoever
    /// opens envelopes of others should refuse (see
    /// [`pbes2`]). A plaintext key is
    /// read all the same, so this does not insist on encryption.
    pub fn limits(mut self, limits: Pbes2Limits) -> Self {
        self.limits = limits;
        self
    }
}

impl AnyPrivateKey {
    /// Borrows this key as a [`CertSigner`] for issuing certificates, CRLs, and
    /// OCSP responses (e.g. via [`Certificate::self_signed_with_sans`] or
    /// [`Certificate::self_signed_general`]).
    ///
    /// The signature variants (RSA, ECDSA, ML-DSA) map directly; the
    /// key-agreement variant (X25519) cannot produce signatures and
    /// returns [`Error::UnsupportedAlgorithm`].
    ///
    /// [`CertSigner`]: crate::x509::CertSigner
    /// [`Certificate::self_signed_with_sans`]: crate::x509::Certificate::self_signed_with_sans
    /// [`Certificate::self_signed_general`]: crate::x509::Certificate::self_signed_general
    pub fn cert_signer(&self) -> Result<super::CertSigner<'_>, Error> {
        use super::CertSigner;
        Ok(match self {
            AnyPrivateKey::MlDsa(k) => CertSigner::MlDsa(k),
            AnyPrivateKey::Rsa(k) => CertSigner::Rsa(k),
            AnyPrivateKey::Ecdsa(k) => CertSigner::Ecdsa(k),
            AnyPrivateKey::X25519(_) => {
                return Err(Error::UnsupportedAlgorithm);
            }
        })
    }

    /// Parses a PKCS#8 private key from DER, returning the algorithm-specific
    /// variant. Handles both plaintext `PrivateKeyInfo` and PBES2
    /// `EncryptedPrivateKeyInfo` - the latter requires
    /// `opts.`[`password`](Pkcs8ReadOptions::password) (else
    /// [`Error::PasswordRequired`]); a plaintext key ignores any supplied
    /// password.
    ///
    /// Encrypted input is PBES2 (PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512, and
    /// AES-256 in CBC or GCM mode) within the
    /// [`limits`](Pkcs8ReadOptions::limits), by default those that admit what
    /// `openssl pkcs8 -topk8` writes.
    /// Anything else in its place is [`Error::Decryption`] with the cause: a
    /// wrong password, which cannot be told from a damaged file, or an iteration
    /// count outside the limits. An algorithm this crate does not support, or
    /// that the limits exclude, yields
    /// [`Error::UnsupportedAlgorithm`], in the envelope as in the key.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "The public parser takes its options by value like the PEM entry point"
    )]
    pub fn from_pkcs8_der(der: &[u8], opts: Pkcs8ReadOptions) -> Result<Self, Error> {
        Self::load(der, is_encrypted_pkcs8(der)?, &opts)
    }

    fn load(der: &[u8], encrypted: bool, opts: &Pkcs8ReadOptions) -> Result<Self, Error> {
        // The decrypted PrivateKeyInfo is secret: keep it in a wiped buffer
        // for the per-type parser and let nothing of it outlive this call.
        let decrypted: Zeroizing<Vec<u8>>;
        let plain: &[u8] = if encrypted {
            let password = opts.password.ok_or(Error::PasswordRequired)?;
            decrypted = decrypt_pkcs8(der, password, &opts.limits)?;
            &decrypted
        } else {
            der
        };

        let info = PrivateKeyInfo::parse(plain)?;
        let alg = info.alg_oid.as_slice();
        if alg == oid::RSA_ENCRYPTION {
            Ok(AnyPrivateKey::Rsa(BoxedRsaPrivateKey::from_pkcs8_info(
                &info,
                &opts.rsa_policy,
            )?))
        } else if alg == oid::EC_PUBLIC_KEY {
            Ok(AnyPrivateKey::Ecdsa(
                BoxedEcdsaPrivateKey::from_pkcs8_info(&info).map_err(Error::Ec)?,
            ))
        } else if crate::mldsa::ParameterSet::from_oid(alg).is_some() {
            // The generic parser accepts attributes and explicit public fields.
            // Give RFC 9881 the original encoding so neither can slip through.
            Ok(Self::MlDsa(crate::mldsa::PrivateKey::from_pkcs8_der(
                plain,
            )?))
        } else if alg == oid::ID_X25519 {
            Ok(AnyPrivateKey::X25519(X25519PrivateKey::from_pkcs8_info(
                &info,
            )?))
        } else {
            Err(Error::UnsupportedAlgorithm)
        }
    }

    /// Parses one PKCS#8 private key from PEM. The label must agree with the
    /// body. A document containing both plaintext and encrypted keys is
    /// ambiguous and rejected. See [`Self::from_pkcs8_der`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "The public parser takes its options by value like the DER entry point"
    )]
    pub fn from_pkcs8_pem(pem: &str, opts: Pkcs8ReadOptions) -> Result<Self, Error> {
        let (label, encrypted) = match (
            pem.contains("-----BEGIN PRIVATE KEY-----"),
            pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
        ) {
            (true, false) => ("PRIVATE KEY", false),
            (false, true) => ("ENCRYPTED PRIVATE KEY", true),
            _ => return Err(crate::der::Error::Pem.into()),
        };
        let der = Zeroizing::new(pem_decode(pem, label)?);
        if is_encrypted_pkcs8(&der)? != encrypted {
            return Err(Error::Malformed);
        }
        Self::load(&der, encrypted, &opts)
    }
}

/// Distinguishes a plaintext `PrivateKeyInfo` (first inner element is the
/// version `INTEGER`) from an `EncryptedPrivateKeyInfo` (first inner element is
/// the PBES2 `AlgorithmIdentifier` `SEQUENCE`).
fn is_encrypted_pkcs8(der: &[u8]) -> Result<bool, Error> {
    let seq = Reader::only_sequence(der)?;
    match seq.peek_tag() {
        Some(tag::INTEGER) => Ok(false),
        Some(tag::SEQUENCE) => Ok(true),
        _ => Err(Error::Malformed),
    }
}

/// Decrypts a PBES2 `EncryptedPrivateKeyInfo` to its inner PKCS#8 DER.
fn decrypt_pkcs8(
    der: &[u8],
    password: &[u8],
    limits: &Pbes2Limits,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    pbes2::decrypt_private_key(der, password, limits).map_err(|error| match error {
        pbes2::Error::UnsupportedAlgorithm => Error::UnsupportedAlgorithm,
        cause => Error::Decryption(cause),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::CurveId;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn rng(seed: &[u8]) -> HmacDrbg<Sha256> {
        HmacDrbg::<Sha256>::fixed(seed, b"nonce", &[])
    }

    #[test]
    fn dispatch_ecdsa() {
        let mut r = rng(b"any-ec");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut r).unwrap();
        let der = sk.to_pkcs8_der();
        match AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new()).unwrap() {
            AnyPrivateKey::Ecdsa(k) => {
                assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
            }
            other => panic!("wrong variant: {other:?}"),
        }
        // PEM path too.
        let pem = sk.to_pkcs8_pem();
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, Pkcs8ReadOptions::new()).unwrap(),
            AnyPrivateKey::Ecdsa(_)
        ));
    }

    #[test]
    fn pkcs8_pem_uses_the_encapsulation_label() {
        use crate::der::pem_encode;
        let key = X25519PrivateKey::from_bytes([42; 32]);
        let plain = pem_encode("PRIVATE KEY", &key.to_pkcs8_der());
        let parse = |s: &str| AnyPrivateKey::from_pkcs8_pem(s, Pkcs8ReadOptions::new());
        let commented = ["Convert to ENCRYPTED PRIVATE KEY after import.\n", &plain].concat();
        assert!(matches!(parse(&commented), Ok(AnyPrivateKey::X25519(_))));
        let mislabeled = pem_encode("ENCRYPTED PRIVATE KEY", &key.to_pkcs8_der());
        assert!(parse(&mislabeled).is_err());
        assert!(parse(&[plain, mislabeled].concat()).is_err());
    }

    #[test]
    fn unsupported_encryption_algorithm_is_reported() {
        use crate::der::{encode_octet_string, encode_sequence, oid_tlv};
        let alg = encode_sequence(&oid_tlv(&[1, 2, 840, 113549, 1, 5, 3]));
        let envelope = encode_sequence(&[alg, encode_octet_string(&[0; 16])].concat());
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&envelope, Pkcs8ReadOptions::new().password(b"pw")),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn dispatch_x25519_checks_embedded_key_and_parameters() {
        use crate::der::{
            encode_integer, encode_null, encode_octet_string, encode_sequence, encode_tlv, oid_tlv,
        };
        let key = X25519PrivateKey::from_bytes([42; 32]);
        let check = |params: Vec<u8>, public: [u8; 32]| {
            let alg = encode_sequence(&[oid_tlv(oid::ID_X25519), params].concat());
            let private = encode_octet_string(&encode_octet_string(&key.to_bytes()));
            let bits = encode_tlv(0x81, &[&[0][..], &public].concat());
            let der = encode_sequence(&[encode_integer(&[1]), alg, private, bits].concat());
            AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new())
        };
        assert!(matches!(
            check(Vec::new(), key.public_key().to_bytes()),
            Ok(AnyPrivateKey::X25519(_))
        ));
        assert!(matches!(
            check(encode_null(), key.public_key().to_bytes()),
            Err(Error::Der(crate::der::Error::Malformed))
        ));
        assert!(matches!(
            check(Vec::new(), [0; 32]),
            Err(Error::Der(crate::der::Error::Malformed))
        ));
    }

    #[test]
    fn dispatch_rsa() {
        let key = crate::test_util::rsa_test_key_a();
        let der = key.to_pkcs8_der();
        let strict = crate::rsa::RsaPolicy {
            min_bits: 4096,
            ..Default::default()
        };
        let opts = Pkcs8ReadOptions::new().rsa_policy(strict);
        assert!(AnyPrivateKey::from_pkcs8_der(&der, opts.clone()).is_err());
        let params = crate::der::pkcs8::pbes2::Pbes2Params {
            kdf: crate::der::pkcs8::pbes2::KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: crate::der::pkcs8::pbes2::CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let pem = key
            .to_pkcs8_pem_encrypted(b"pw", &params, &mut rng(b"rsa-policy"))
            .unwrap();
        assert!(AnyPrivateKey::from_pkcs8_pem(&pem, opts.password(b"pw")).is_err());
        let encrypted = key
            .to_pkcs8_der_encrypted(b"pw", &params, &mut rng(b"rsa-policy-der"))
            .unwrap();
        let read = |policy| {
            BoxedRsaPrivateKey::from_pkcs8_der_encrypted_with_policy(&encrypted, b"pw", policy)
        };
        assert!(read(&strict).is_err() && read(&crate::rsa::RsaPolicy::DEFAULT).is_ok());
        let public = key.public_key().to_pkcs1_pem();
        let read =
            |policy| crate::rsa::BoxedRsaPublicKey::from_pkcs1_pem_with_policy(&public, policy);
        assert!(read(&strict).is_err() && read(&crate::rsa::RsaPolicy::DEFAULT).is_ok());
        let defaults = Pkcs8ReadOptions::new().password(b"pw");
        assert!(AnyPrivateKey::from_pkcs8_pem(&pem, defaults).is_ok());
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&der, Pkcs8ReadOptions::new()).unwrap(),
            AnyPrivateKey::Rsa(_)
        ));
    }

    #[test]
    fn encrypted_roundtrip_and_password_errors() {
        let mut r = rng(b"any-enc");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut r).unwrap();
        let params = crate::der::pkcs8::pbes2::Pbes2Params {
            kdf: crate::der::pkcs8::pbes2::KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: crate::der::pkcs8::pbes2::CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let pem = sk
            .to_pkcs8_pem_encrypted(b"swordfish", &params, &mut r)
            .unwrap();

        // Correct password decrypts and dispatches.
        let opts = Pkcs8ReadOptions::new().password(b"swordfish");
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, opts).unwrap(),
            AnyPrivateKey::Ecdsa(_)
        ));
        // Missing password is reported distinctly.
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, Pkcs8ReadOptions::new()),
            Err(Error::PasswordRequired)
        ));
        // Wrong password fails to decrypt.
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_pem(&pem, Pkcs8ReadOptions::new().password(b"wrong")),
            Err(Error::Decryption(
                crate::der::pkcs8::pbes2::Error::Decryption
            ))
        ));
    }

    /// Each fault asks for something else of whoever has the file, and what is
    /// inside of a CBC envelope never says that its padding was right.
    #[test]
    fn a_refused_envelope_says_why() {
        use crate::der::pkcs8::pbes2::{self, CipherChoice, KdfChoice, Pbes2Params};
        use crate::der::{encode_octet_string, encode_sequence, oid_tlv};
        let mut r = rng(b"refused-envelope");
        let read =
            |der: &[u8]| AnyPrivateKey::from_pkcs8_der(der, Pkcs8ReadOptions::new().password(b"p"));
        for cipher in [CipherChoice::Aes256Cbc, CipherChoice::Aes256Gcm] {
            let params = Pbes2Params {
                kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
                cipher,
                salt_len: 16,
            };
            // It decrypts, and there is no key in it.
            let envelope = pbes2::encrypt(b"not a key", b"p", &params, &mut r).unwrap();
            assert!(matches!(
                read(&envelope),
                Err(Error::Decryption(pbes2::Error::Decryption))
            ));
        }

        // Fewer iterations than anybody should use.
        let sequence = |parts: &[Vec<u8>]| encode_sequence(&parts.concat());
        let envelope = pbes2::weak_iteration_envelope();
        assert!(matches!(
            read(&envelope),
            Err(Error::Decryption(pbes2::Error::IterationsOutOfRange {
                iterations: 999,
                min: 1_000,
                ..
            }))
        ));
        let truncated = sequence(&[
            sequence(&[oid_tlv(&[1, 2, 840, 113549, 1, 5, 13])]),
            encode_octet_string(&[]),
        ]);
        assert!(matches!(
            read(&truncated),
            Err(Error::Decryption(pbes2::Error::BadEncoding))
        ));
    }

    /// OpenSSL 3.x interop: load the
    /// plaintext and PBES2 (PBKDF2-SHA256/AES-256-CBC) P-256 keys through the
    /// generic entry point.
    #[test]
    fn openssl_interop() {
        const PLAIN: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPWfLPOd/TFwWJTCr\n\
E5f4wo4KaaIPIAZWZMFAqEMjTfKhRANCAAQ2q5yE2IGZsOoMACF7A+349UNU4/bo\n\
HCwXnzad7AT3M3i/cpHzz4hQ5SamPVsiQHh79RPMIhptanrHl+IqHnZW\n\
-----END PRIVATE KEY-----\n";
        const ENC: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
MIH1MGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBCY+UTuXFns/MwLo3Ki\n\
xoqQAgMBhqAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEED21Z94FK0DiNUk7\n\
kyKSLr4EgZBQ3Gv8EdxHAbYJW4EQErkkR2BQcDXl94uMRcxb9grTUueECvaCoOJ\n\
FN7ev05ViuIhHs4Nf8urHf8E9mS7xW18RnHM0LqbtkLBpFgOCM7v0JXWsyacSGg\n\
E2aHEj9+RUM5NRAvRB/ggKn1BUHMrJ1RRFpTJHBmL+XV9GJ8KiIeIyiCcogoils\n\
x2dqVh/sT12MnE=\n\
-----END ENCRYPTED PRIVATE KEY-----\n";
        let a = AnyPrivateKey::from_pkcs8_pem(PLAIN, Pkcs8ReadOptions::new()).unwrap();
        let b = AnyPrivateKey::from_pkcs8_pem(ENC, Pkcs8ReadOptions::new().password(b"swordfish"))
            .unwrap();
        // The same key as `openssl pkcs8 -topk8` writes it by itself: PBKDF2
        // with 2048 iterations, and CBC.
        const DEFAULT: &str = include_str!("../../testdata/p256_pkcs8_openssl_default.pem");
        let opts = || Pkcs8ReadOptions::new().password(b"swordfish");
        let der = pem_decode(DEFAULT, "ENCRYPTED PRIVATE KEY").unwrap();
        let c = AnyPrivateKey::from_pkcs8_pem(DEFAULT, opts()).unwrap();
        let d = AnyPrivateKey::from_pkcs8_der(&der, opts()).unwrap();
        let point = |key: &AnyPrivateKey| match key {
            AnyPrivateKey::Ecdsa(ec) => {
                assert_eq!(ec.curve(), CurveId::P256);
                ec.public_key().to_sec1()
            }
            other => panic!("expected ECDSA, got {other:?}"),
        };
        for k in [b, c, d] {
            assert_eq!(point(&k), point(&a));
        }

        // Whoever wants better files says so.
        let strict = Pbes2Limits {
            min_iterations: 10_000,
            ..Pbes2Limits::DEFAULT
        };
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&der, opts().limits(strict)),
            Err(Error::Decryption(pbes2::Error::IterationsOutOfRange {
                iterations: 2048,
                min: 10_000,
                ..
            }))
        ));
        let gcm_only = Pbes2Limits {
            allow_cbc: false,
            ..Pbes2Limits::DEFAULT
        };
        for (pem, expected) in [(DEFAULT, false), (PLAIN, true)] {
            let read = AnyPrivateKey::from_pkcs8_pem(pem, opts().limits(gcm_only));
            assert_eq!(read.is_ok(), expected);
        }
    }

    #[test]
    fn unsupported_algorithm_is_reported() {
        // PKCS#8 with a bogus privateKeyAlgorithm OID (1.2.3): version INTEGER 0,
        // algid SEQUENCE { OID 1.2.3 }, empty privateKey OCTET STRING.
        let der: &[u8] = &[
            0x30, 0x0b, // SEQUENCE (11 content bytes)
            0x02, 0x01, 0x00, // version 0
            0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, // SEQUENCE { OID 1.2.3 }
            0x04, 0x00, // privateKey OCTET STRING (empty)
        ];
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(der, Pkcs8ReadOptions::new()),
            Err(Error::UnsupportedAlgorithm)
        ));
        // A well-formed Ed25519 key is one of them.
        let ed25519 = crate::der::pkcs8::encode_curve_private_key(oid::ID_ED25519, &[7; 32]);
        assert!(matches!(
            AnyPrivateKey::from_pkcs8_der(&ed25519, Pkcs8ReadOptions::new()),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    /// RFC 5958 §2: only v1 (0) and v2 (1) exist. Any other version is
    /// Malformed before the algorithm is even looked at; the two defined
    /// values get past the version gate (and then trip on the bogus OID).
    #[test]
    fn pkcs8_version_must_be_v1_or_v2() {
        let with_version = |v: u8| -> alloc::vec::Vec<u8> {
            alloc::vec![
                0x30, 0x0b, // SEQUENCE (11 content bytes)
                0x02, 0x01, v, // version
                0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, // SEQUENCE { OID 1.2.3 }
                0x04, 0x00, // privateKey OCTET STRING (empty)
            ]
        };
        for v in [0u8, 1] {
            assert!(matches!(
                AnyPrivateKey::from_pkcs8_der(&with_version(v), Pkcs8ReadOptions::new()),
                Err(Error::UnsupportedAlgorithm)
            ));
        }
        for v in [2u8, 3, 0x7f] {
            assert!(matches!(
                AnyPrivateKey::from_pkcs8_der(&with_version(v), Pkcs8ReadOptions::new()),
                Err(Error::Der(crate::der::Error::Malformed))
            ));
        }
    }
}
