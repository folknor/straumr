//! The structure around a private key, by one table for every type of key, through the
//! reader for the type and the one that finds it out, and what each reader says to a key that
//! is not of its type.

use super::*;
use crate::algorithm_oid;
use crate::der::{
    Error, Fault, Oid, encode_bit_string, encode_context, encode_null, encode_octet_string,
    encode_oid, encode_sequence, encode_tlv, tag,
};
use crate::ec::{CurveId, EcdsaPrivateKey, X25519PrivateKey};
use crate::hash::Sha256;
use crate::keys::pbes2::{self, CipherChoice, Pbes2Params};
use crate::keys::pkcs8::PrivateKeyInfo;
use crate::mldsa::{self, ParameterSet};
use crate::mlkem::{KeyValidationError, MlKem768DecapsKey, MlKem1024DecapsKey};
use crate::rsa::RsaPrivateKey;
use crate::test_util::FixtureDrbg;
use crate::test_util::{drbg, rsa_test_key_a, rsa_test_key_b};
use crate::{SecretBytes, SecretPem};
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Rsa,
    Ec,
    X25519,
    MlDsa,
}

/// What becomes of a file.
#[derive(Clone, Copy, Debug)]
enum Expected {
    Key,
    /// The structure is refused, before anybody looks at the key.
    Envelope(Error),
    /// The key in it is refused, for the same reason by whatever way it is read.
    Refused(PrivateKeyError),
}

/// A key as it is written here, taken apart.
struct Sample {
    kind: Kind,
    /// The whole file.
    written: Vec<u8>,
    oid: Oid<'static>,
    parameters: Vec<u8>,
    private: Vec<u8>,
    public: Vec<u8>,
    /// Of another key of this type.
    foreign: Vec<u8>,
}

impl Kind {
    fn read(self, der: &[u8]) -> Result<Vec<u8>, PrivateKeyError> {
        self.typed(der, &PrivateKeyReadOptions::new())
    }
    fn typed(self, der: &[u8], opts: &PrivateKeyReadOptions) -> Result<Vec<u8>, PrivateKeyError> {
        let written = match self {
            Self::Rsa => opts.read_der_as::<RsaPrivateKey>(der)?.to_pkcs8_der(),
            Self::Ec => opts.read_der_as::<EcdsaPrivateKey>(der)?.to_pkcs8_der(),
            Self::X25519 => opts.read_der_as::<X25519PrivateKey>(der)?.to_pkcs8_der(),
            Self::MlDsa => opts
                .read_der_as::<mldsa::MlDsaPrivateKey>(der)?
                .to_pkcs8_der(),
        };
        Ok(written.to_vec())
    }
}

impl Sample {
    fn new(
        kind: Kind,
        oid: Oid<'static>,
        written: Vec<u8>,
        public: Vec<u8>,
        foreign: Vec<u8>,
    ) -> Self {
        let info = PrivateKeyInfo::parse(&written).unwrap();
        assert_eq!(info.algorithm().oid(), oid);
        assert!(info.public_key().is_none());
        assert_ne!(public, foreign);
        let parameters = info.algorithm().raw_parameters().unwrap_or_default();
        let (parameters, private) = (parameters.to_vec(), info.private_key().to_vec());
        Self {
            kind,
            written,
            oid,
            parameters,
            private,
            public,
            foreign,
        }
    }

    fn algorithm(&self) -> Vec<u8> {
        raw_identifier(self.oid, &self.parameters)
    }

    /// This key with other things around it.
    fn wrapped(&self, version: &[u8], tail: &[&[u8]]) -> Vec<u8> {
        self.under(&self.algorithm(), version, tail)
    }

    fn under(&self, algorithm: &[u8], version: &[u8], tail: &[&[u8]]) -> Vec<u8> {
        encode_sequence(
            &[
                &encode_tlv(tag::Tag::INTEGER, version),
                algorithm,
                &encode_octet_string(&self.private),
                &tail.concat(),
            ]
            .concat(),
        )
    }

    /// The reader for the type and the one that finds it out agree.
    #[track_caller]
    fn check(&self, der: &[u8], expected: Expected) {
        let any = |cause| Err(PrivateKeyError::from(cause));
        let (typed, any) = match expected {
            Expected::Key => (Ok(self.written.clone()), Ok(self.written.clone())),
            Expected::Envelope(cause) => (Err(PrivateKeyError::Der(cause)), any(cause)),
            Expected::Refused(error) => (Err(error), Err(error)),
        };
        assert_eq!(self.kind.read(der), typed, "{:?} {der:02x?}", self.kind);
        assert_eq!(read_any(der), any, "{:?} {der:02x?}", self.kind);
    }
}

fn read_any(der: &[u8]) -> Result<Vec<u8>, PrivateKeyError> {
    let options = PrivateKeyReadOptions::new().password(crate::kdf::Password(b"p"));
    let key = options.read_der(der).map(|loaded| loaded.key)?;
    Ok(key.to_pkcs8_der().to_vec())
}

fn samples() -> [Sample; 4] {
    let rsa = [rsa_test_key_a(), rsa_test_key_b()];
    let ec = [7, 8].map(|d| EcdsaPrivateKey::from_bytes(CurveId::P256, &[d]).unwrap());
    let x25519 = [7, 8].map(|d| X25519PrivateKey::from_bytes(&[d; 32]));
    let mldsa = [7, 8].map(|d| mldsa::MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[d; 32]));
    let [public, foreign] = rsa.each_ref().map(|key| key.public_key().to_pkcs1_der());
    let written = rsa[0].to_pkcs8_der().to_vec();
    let oid = algorithm_oid::RSA_ENCRYPTION;
    let rsa = Sample::new(Kind::Rsa, oid, written, public, foreign);
    let [public, foreign] = ec.each_ref().map(|key| key.public_key().to_sec1());
    let written = ec[0].to_pkcs8_der().to_vec();
    let oid = algorithm_oid::EC_PUBLIC_KEY;
    let ec = Sample::new(Kind::Ec, oid, written, public, foreign);
    let [public, foreign] = x25519
        .each_ref()
        .map(|key| key.public_key().as_bytes().to_vec());
    let written = x25519[0].to_pkcs8_der().to_vec();
    let oid = algorithm_oid::ID_X25519;
    let x25519 = Sample::new(Kind::X25519, oid, written, public, foreign);
    let [public, foreign] = mldsa
        .each_ref()
        .map(|key| key.public_key().as_bytes().to_vec());
    let written = mldsa[0].to_pkcs8_der().to_vec();
    let oid = algorithm_oid::ID_ML_DSA_44;
    let mldsa = Sample::new(Kind::MlDsa, oid, written, public, foreign);
    // The arms below and the fixture list must grow together. Public-only
    // algorithms have a separate row in the SPKI check below.
    macro_rules! inventory {
        ($($family:ident => $sample:ident),+) => {{
            let private = |key:AnyPrivateKey| match key {
                $(AnyPrivateKey::$family(_) => PrivateKeyKind::$family,)+
            };
            let public = |key:AnyPublicKey| match key {
                $(AnyPublicKey::$family(_) => Some(PrivateKeyKind::$family),)+
                AnyPublicKey::RsaPss(_,_) => None,
            };
            let check = |sample:&Sample, family:PrivateKeyKind| {
                let options = PrivateKeyReadOptions::new().expected(family);
                let key = options.read_der(&sample.written).map(|loaded|loaded.key).unwrap();
                assert_eq!(private(key),family);
                let der = encode_sequence(&[sample.algorithm(),encode_bit_string(&sample.public)].concat());
                let key = AnyPublicKey::from_spki_der(&der).unwrap();
                assert_eq!(key.to_spki_der(),der);
                assert_eq!(public(key),Some(family));
            };
            $(check(&$sample,PrivateKeyKind::$family);)+
            let pss = raw_identifier(algorithm_oid::ID_RSASSA_PSS,&[]);
            let der = encode_sequence(&[pss, encode_bit_string(&rsa.public)].concat());
            let key = AnyPublicKey::from_spki_der(&der).unwrap();
            assert_eq!(key.to_spki_der(),der);
            assert_eq!(public(key),None);
            [$($sample),+]
        }}
    }
    inventory!(Rsa=>rsa, Ecdsa=>ec, X25519=>x25519, MlDsa=>mldsa)
}

#[test]
fn pem_selection_precedes_signer_suitability() {
    use crate::{
        der::{PemError, pem_encode},
        jose::Ps256Signer,
    };
    let samples = samples();
    let rsa = pem_encode(crate::der::PemLabel::PrivateKey, &samples[0].written);
    for sample in samples {
        let pem = pem_encode(crate::der::PemLabel::PrivateKey, &sample.written);
        let adjacent = pem_encode(crate::der::PemLabel::Certificate, &[0x30, 0]) + &pem;
        let read = |s: &str| {
            PrivateKeyReadOptions::new()
                .read_pem(s)
                .map(|loaded| loaded.key)
        };
        assert!(read(&adjacent).is_ok());
        assert_eq!(
            Ps256Signer::from_pem(&adjacent).is_ok(),
            sample.kind == Kind::Rsa
        );
        for pair in [rsa.clone() + &pem, pem.clone() + &rsa] {
            assert_eq!(
                read(&pair).err(),
                Some(PrivateKeyError::Der(PemError::Several.into()))
            );
            assert_eq!(
                Ps256Signer::from_pem(&pair).err(),
                Some(PrivateKeyError::Der(PemError::Several.into()))
            );
        }
    }
}

/// `[1] IMPLICIT BIT STRING` with a count of unused bits in front.
fn public_field(unused: u8, key: &[u8]) -> Vec<u8> {
    encode_tlv(
        crate::der::tag::Tag::fixed::<0x81>(),
        &[&[unused][..], key].concat(),
    )
}

/// Attributes with one in them, a key usage.
fn key_usage() -> Vec<u8> {
    let bits = encode_tlv(tag::Tag::BIT_STRING, &[0, 0x10]);
    let usage = [
        encode_oid(crate::oid!(2, 5, 29, 15)),
        encode_tlv(tag::Tag::SET, &bits),
    ];
    encode_context::<0>(&encode_sequence(&usage.concat()))
}

const V1: &[u8] = &[0];
const V2: &[u8] = &[1];

#[test]
fn one_envelope_for_every_type_of_key() {
    use Expected::{Envelope, Key, Refused};
    let usage = key_usage();
    for sample in samples() {
        let public = public_field(0, &sample.public);
        let explicit = encode_context::<1>(&encode_bit_string(&sample.public));
        let foreign = public_field(0, &sample.foreign);
        let uneven = public_field(1, &[&sample.public[..], &[0]].concat());
        let miscounted = public_field(1, &sample.public);
        assert_eq!(sample.wrapped(V1, &[]), sample.written);
        // They are no part of what is said of the key, so they change nothing.
        for attributes in [&[][..], &[0xa0, 0], &usage] {
            for (version, tail, expected) in [
                (V1, &[][..], Ok(Key)),
                (V2, &[], Ok(Key)),
                (V2, &[0x81], Err(Fault::Truncated)),
                (V2, &[0x81, 1], Err(Fault::Truncated)),
                (V2, &[5, 0], Err(Fault::UnexpectedTag(5))),
                (V1, &public, Err(Fault::TrailingData)),
                (V2, &public, Ok(Key)),
                (V1, &explicit, Err(Fault::TrailingData)),
                (V2, &explicit, Err(Fault::UnexpectedTag(0xa1))),
                (
                    V2,
                    &foreign,
                    Ok(Refused(PrivateKeyError::PublicKeyMismatch)),
                ),
                (
                    V2,
                    &[0x81, 1, 0],
                    Ok(Refused(PrivateKeyError::PublicKeyMismatch)),
                ),
                (V2, &[0x81, 0], Err(Fault::Contents)),
                (V2, &uneven, Err(Fault::Contents)),
                (V2, &miscounted, Err(Fault::Contents)),
            ] {
                let der = sample.wrapped(version, &[attributes, tail]);
                let position = der.len() - tail.len();
                sample.check(
                    &der,
                    expected.unwrap_or_else(|fault| {
                        Envelope(Error::At {
                            position,
                            expected: (version == V2).then_some(0x81),
                            fault,
                        })
                    }),
                );
            }
        }
        for (version, tail, fault) in [
            (&[2][..], &public[..], Fault::Pkcs8Version),
            (&[2], &[], Fault::Pkcs8Version),
            (&[0x7f], &[], Fault::Pkcs8Version),
            (&[0xff], &[], Fault::NegativeInteger),
            (&[0, 0], &[], Fault::NonMinimalInteger),
            (&[0, 1], &public, Fault::NonMinimalInteger),
            (&[], &[], Fault::EmptyInteger),
        ] {
            let der = sample.wrapped(version, &[tail]);
            let position = crate::der::Reader::only_sequence(&der).unwrap().position();
            sample.check(
                &der,
                Envelope(Error::invalid(position, tag::INTEGER, fault)),
            );
        }
        let valueless = encode_context::<0>(&encode_sequence(
            &[&encode_oid(crate::oid!(2, 5, 29, 15))[..], &[0x31, 0]].concat(),
        ));
        let der = sample.wrapped(V1, &[&valueless]);
        sample.check(
            &der,
            Envelope(Error::invalid(der.len() - 2, tag::SET, Fault::Contents)),
        );
        for (version, first, second) in [
            (V1, &[][..], &[5, 0][..]),
            (V2, &public, &public),
            (V2, &public, &usage),
            (V1, &usage, &usage),
        ] {
            let der = sample.wrapped(version, &[first, second]);
            sample.check(&der, Envelope(Error::trailing(der.len() - second.len())));
        }
        let der = sample.wrapped(V2, &[&usage, &usage]);
        sample.check(
            &der,
            Envelope(Error::invalid(
                der.len() - usage.len(),
                0x81,
                Fault::UnexpectedTag(0xa0),
            )),
        );
        let more = [&sample.written[..], &[0]].concat();
        sample.check(&more, Envelope(Error::trailing(sample.written.len())));
    }
}

/// All of the public key counts: for RSA the last octet is one of the exponent alone.
#[test]
fn every_octet_of_the_public_key_counts() {
    use Expected::{Key, Refused};
    let samples = samples();
    let [_, ec, x25519, _] = &samples;
    for sample in &samples {
        let mut public = sample.public.clone();
        *public.last_mut().unwrap() ^= 2;
        let der = sample.wrapped(V2, &[&public_field(0, &public)]);
        sample.check(&der, Refused(PrivateKeyError::PublicKeyMismatch));
        let mut public = sample.public.clone();
        public[0] ^= 1;
        let der = sample.wrapped(V2, &[&public_field(0, &public)]);
        sample.check(&der, Refused(PrivateKeyError::PublicKeyMismatch));
    }
    let der = x25519.wrapped(V2, &[&public_field(0, &[0; 32])]);
    x25519.check(&der, Refused(PrivateKeyError::PublicKeyMismatch));

    // The compressed form is the same point.
    let mut point = ec.public[..33].to_vec();
    point[0] = 2 | (ec.public[64] & 1);
    ec.check(&ec.wrapped(V2, &[&public_field(0, &point)]), Key);
    point[0] ^= 1;
    let der = ec.wrapped(V2, &[&public_field(0, &point)]);
    ec.check(&der, Refused(PrivateKeyError::PublicKeyMismatch));
}

#[test]
fn an_x25519_key_has_32_octets() {
    let [_, _, mut x25519, _] = samples();
    let encoding = |cause| PrivateKeyError::Der(cause);
    let whole = encode_octet_string(&[7; 32]);
    for (private, error) in [
        (encode_octet_string(&[7; 31]), PrivateKeyError::X25519Length),
        (encode_octet_string(&[7; 33]), PrivateKeyError::X25519Length),
        (encode_octet_string(&[]), PrivateKeyError::X25519Length),
        (
            whole[..33].to_vec(),
            encoding(Error::invalid(14, tag::OCTET_STRING, Fault::Truncated)),
        ),
        (
            [&whole[..], &[0]].concat(),
            encoding(Error::trailing(14 + whole.len())),
        ),
    ] {
        x25519.private = private;
        x25519.check(&x25519.wrapped(V1, &[]), Expected::Refused(error));
    }
}

/// The identifier comes before its parameters, and after the structure as a whole.
#[test]
fn a_key_of_another_type_is_called_that() {
    let samples = samples();
    let everywhere = |file: &dyn Fn(&Sample, &[u8]) -> Vec<u8>, expected: &dyn Fn(usize) -> _| {
        let other = raw_identifier(crate::oid!(1, 2, 3), &encode_octet_string(&[1]));
        let pss = raw_identifier(algorithm_oid::ID_RSASSA_PSS, &[]);
        for reader in samples.iter().map(|sample| sample.kind) {
            for sample in samples.iter().filter(|sample| sample.kind != reader) {
                let der = file(sample, &sample.algorithm());
                let read = reader.read(&der);
                assert_eq!(read.err(), Some(expected(der.len())), "{:?}", sample.kind);
            }
            for algorithm in [&other, &pss] {
                let der = file(&samples[0], algorithm);
                let read = reader.read(&der);
                assert_eq!(read.err(), Some(expected(der.len())), "{algorithm:02x?}");
            }
        }
    };
    everywhere(
        &|sample, algorithm| sample.under(algorithm, V1, &[]),
        &|_| PrivateKeyError::WrongKind,
    );
    everywhere(
        &|sample, algorithm| {
            sample.under(algorithm, V2, &[&key_usage(), &public_field(0, b"any key")])
        },
        &|_| PrivateKeyError::WrongKind,
    );
    everywhere(
        &|sample, algorithm| sample.under(algorithm, V2, &[]),
        &|_| PrivateKeyError::WrongKind,
    );
    everywhere(
        &|sample, algorithm| sample.under(algorithm, V2, &[&[0x81]]),
        &|end| PrivateKeyError::Der(Error::invalid(end - 1, 0x81, Fault::Truncated)),
    );
    everywhere(
        &|sample, algorithm| sample.under(algorithm, V1, &[&encode_null()]),
        &|end| PrivateKeyError::Der(Error::trailing(end - 2)),
    );

    // Nobody but the reader for RSA knows what its parameters have to be.
    let [rsa, others @ ..] = &samples;
    let odd = raw_identifier(rsa.oid, &[5, 1, 0]);
    let two = raw_identifier(rsa.oid, &[5, 0, 5, 0]);
    for reader in others.iter().map(|sample| sample.kind) {
        let read = |algorithm| reader.read(&rsa.under(algorithm, V1, &[])).err();
        assert_eq!(read(&odd), Some(PrivateKeyError::WrongKind));
        assert_eq!(read(&two), Some(PrivateKeyError::Der(Error::trailing(22))));
    }

    // Whoever asks for any type hears that this one is not here, and not of a fault in it.
    for oid in [algorithm_oid::ID_RSASSA_PSS, algorithm_oid::ID_ED25519] {
        let der = rsa.under(&raw_identifier(oid, &[]), V1, &[]);
        assert_eq!(read_any(&der), Err(PrivateKeyError::UnsupportedAlgorithm));
    }
}

#[test]
fn each_type_has_its_parameters() {
    let [rsa, ec, x25519, mldsa] = &samples();
    let null = encode_null();
    let octets = encode_octet_string(&[]);
    let not = Fault::UnexpectedTag(tag::OCTET_STRING);
    for (sample, parameters, tag, fault) in [
        (rsa, &[][..], Some(tag::NULL), Fault::Truncated),
        (rsa, &octets, Some(tag::NULL), not),
        (rsa, &[5, 1, 0], Some(tag::NULL), Fault::Contents),
        (ec, &[], Some(tag::SEQUENCE), Fault::Truncated),
        (ec, &octets, Some(tag::SEQUENCE), not),
        (x25519, &null, None, Fault::TrailingData),
        (x25519, &octets, None, Fault::TrailingData),
        (mldsa, &null, None, Fault::TrailingData),
        (mldsa, &octets, None, Fault::TrailingData),
    ] {
        let algorithm = raw_identifier(sample.oid, parameters);
        let public = public_field(0, &sample.public);
        for der in [
            sample.under(&algorithm, V1, &[]),
            sample.under(&algorithm, V2, &[&public]),
        ] {
            let position =
                crate::der::Reader::only_sequence(&der).unwrap().position() + 3 + algorithm.len()
                    - parameters.len();
            sample.check(
                &der,
                Expected::Refused(PrivateKeyError::Der(Error::At {
                    position,
                    expected: tag,
                    fault,
                })),
            );
        }
    }
}

/// What comes out of an encrypted file and is no private key structure is told like a wrong
/// password. What is wrong with the key in a sound one is told as it is.
#[test]
fn encryption_hides_only_a_broken_envelope() {
    let mut rng = drbg(b"envelopes", b"nonce");
    let usage = key_usage();
    let undecrypted = PrivateKeyError::Decryption(pbes2::Error::Decryption);
    for sample in samples() {
        let kind = sample.kind;
        let foreign = public_field(0, &sample.foreign);
        let public = public_field(0, &sample.public);
        for cipher in [CipherChoice::Aes256Cbc, CipherChoice::Aes256Gcm] {
            let params = pbes2::test_params(cipher);
            for (tail, expected) in [
                (&[&usage[..], &public][..], Ok(sample.written.clone())),
                (&[&usage], Ok(sample.written.clone())),
                (&[&usage, &[0x81]], Err(undecrypted)),
                (&[&foreign], Err(PrivateKeyError::PublicKeyMismatch)),
            ] {
                let plain = sample.wrapped(V2, tail);
                let sealed = pbes2::encrypt(
                    pbes2::Plaintext(&plain),
                    crate::kdf::Password(b"p"),
                    &params,
                    &mut rng,
                )
                .unwrap();
                use crate::keys::pkcs8::PARSES;
                PARSES.set(0);
                assert_eq!(read_any(&sealed), expected, "{kind:?} {cipher:?}");
                assert_eq!(PARSES.get(), 1);
                PARSES.set(0);
                let typed = kind.typed(
                    &sealed,
                    &PrivateKeyReadOptions::encrypted(crate::kdf::Password(b"p")),
                );
                assert_eq!(typed, expected, "{kind:?} {cipher:?}");
                assert_eq!(PARSES.get(), 1);
            }
        }
    }
}

/// Each type writes what `AnyPrivateKey` does, and that reads all of it.
#[test]
fn every_type_of_key_is_written_in_every_form() {
    let params = pbes2::test_params(CipherChoice::Aes256Gcm);
    macro_rules! check {
        ($key:expr, $any:path, $ty:ty) => {{
            let key = $key;
            let any = $any(key.clone());
            let (der, pem) = (key.to_pkcs8_der(), key.to_pkcs8_pem());
            assert_eq!(*any.to_pkcs8_der(), *der);
            assert_eq!(*any.to_pkcs8_pem(), *pem);
            let rng = || drbg(b"every form", b"nonce");
            let sealed = key
                .to_pkcs8_der_encrypted(crate::kdf::Password(b"p"), &params, &mut rng())
                .unwrap();
            assert_eq!(
                any.to_pkcs8_der_encrypted(crate::kdf::Password(b"p"), &params, &mut rng())
                    .as_ref(),
                Ok(&sealed)
            );
            let sealed_pem = key
                .to_pkcs8_pem_encrypted(crate::kdf::Password(b"p"), &params, &mut rng())
                .unwrap();
            assert_eq!(
                any.to_pkcs8_pem_encrypted(crate::kdf::Password(b"p"), &params, &mut rng())
                    .as_ref(),
                Ok(&sealed_pem)
            );

            assert_eq!(
                *pbes2::decrypt(&sealed, crate::kdf::Password(b"p")).unwrap(),
                *der
            );
            assert_eq!(
                *pbes2::decrypt_pem(&sealed_pem, crate::kdf::Password(b"p")).unwrap(),
                *der
            );
            let required = PrivateKeyReadOptions::authenticated(crate::kdf::Password(b"p"));
            let restored = required.read_pem_as::<$ty>(&sealed_pem).unwrap();
            assert_eq!(*restored.to_pkcs8_der(), *der);
            for plain in [required.read_der(&der), required.read_pem(&pem)] {
                assert_eq!(plain.unwrap_err(), PrivateKeyError::EncryptionRequired);
            }
            for read in [required.read_der(&sealed), required.read_pem(&sealed_pem)] {
                assert_eq!(
                    read.unwrap().origin,
                    KeyOrigin::Encrypted(CipherChoice::Aes256Gcm)
                );
            }
            let strict = required.limits(
                pbes2::Pbes2Limits::new(
                    8,
                    20_000..=30_000,
                    crate::keys::pbes2::CipherPolicy::GcmOnly,
                )
                .unwrap(),
            );
            for read in [strict.read_der(&sealed), strict.read_pem(&sealed_pem)] {
                assert!(matches!(
                    read,
                    Err(PrivateKeyError::Decryption(pbes2::Error::Parameters(
                        pbes2::ParameterError::IterationsOutOfRange { .. }
                    )))
                ));
            }
            let options = || PrivateKeyReadOptions::new().password(crate::kdf::Password(b"p"));
            for read in [
                options().read_der(&der).map(|loaded| loaded.key),
                options().read_pem(&pem).map(|loaded| loaded.key),
                options().read_der(&sealed).map(|loaded| loaded.key),
                options().read_pem(&sealed_pem).map(|loaded| loaded.key),
            ] {
                assert_eq!(*read.unwrap().to_pkcs8_der(), *der);
            }
        }};
    }
    check!(
        rsa_test_key_a(),
        AnyPrivateKey::Rsa,
        crate::rsa::RsaPrivateKey
    );
    for &curve in CurveId::ALL {
        let key = EcdsaPrivateKey::from_bytes(curve, &[7]).unwrap();
        check!(key, AnyPrivateKey::Ecdsa, EcdsaPrivateKey);
    }
    check!(
        X25519PrivateKey::from_bytes(&[7; 32]),
        AnyPrivateKey::X25519,
        X25519PrivateKey
    );
    let set = ParameterSet::MlDsa44;
    let seeded = mldsa::MlDsaPrivateKey::from_seed(set, &[7; 32]);
    let expanded =
        mldsa::MlDsaPrivateKey::from_expanded_bytes(set, seeded.expanded_bytes()).unwrap();
    assert!(expanded.seed().is_none());
    for key in [seeded, expanded] {
        let read = crate::keys::PrivateKeyReadOptions::new()
            .pem_format(crate::keys::PrivateFormat::Pkcs8)
            .read_pem_as::<mldsa::MlDsaPrivateKey>(&key.to_pkcs8_pem())
            .unwrap();
        assert_eq!(*read.to_pkcs8_der(), *key.to_pkcs8_der());
        check!(key, AnyPrivateKey::MlDsa, mldsa::MlDsaPrivateKey);
    }
}

/// Whoever gets a private key in the open gets it in a buffer that wipes itself, or on loan. What
/// is encrypted or public is an ordinary buffer.
#[test]
fn a_private_key_leaves_only_in_a_guarded_buffer() {
    type Rng = FixtureDrbg<Sha256>;
    type Sealed<T> = Result<T, pbes2::EncryptError>;
    macro_rules! check {
        ($($key:ty),+) => {$(
            let _: fn(&$key) -> SecretBytes = <$key>::to_pkcs8_der;
            let _: fn(&$key) -> SecretPem = <$key>::to_pkcs8_pem;
            let _: fn(&$key, crate::kdf::Password<'_>, &Pbes2Params, &mut Rng) -> Sealed<Vec<u8>> =
                <$key>::to_pkcs8_der_encrypted;
            let _: fn(&$key, crate::kdf::Password<'_>, &Pbes2Params, &mut Rng) -> Sealed<String> =
                <$key>::to_pkcs8_pem_encrypted;
        )+};
    }
    check!(
        RsaPrivateKey,
        EcdsaPrivateKey,
        X25519PrivateKey,
        mldsa::MlDsaPrivateKey,
        AnyPrivateKey
    );
    let _: fn(&RsaPrivateKey) -> SecretBytes = RsaPrivateKey::to_pkcs1_der;
    let _: fn(&RsaPrivateKey) -> SecretPem = RsaPrivateKey::to_pkcs1_pem;
    let _: fn(&EcdsaPrivateKey) -> SecretBytes = EcdsaPrivateKey::to_sec1_der;
    let _: fn(&EcdsaPrivateKey) -> SecretPem = EcdsaPrivateKey::to_sec1_pem;
    let _: fn(&EcdsaPrivateKey) -> SecretBytes = EcdsaPrivateKey::to_bytes;
    let _: fn(&X25519PrivateKey) -> &[u8; 32] = X25519PrivateKey::as_bytes;
    let _: fn(&[u8; 32]) -> X25519PrivateKey = X25519PrivateKey::from_bytes;
    macro_rules! lent {
        ($($key:ty),+) => {$(
            let _: fn(&$key) -> &[u8; <$key>::BYTES] = <$key>::as_bytes;
            let _: fn(&[u8; <$key>::BYTES]) -> Result<$key, KeyValidationError> =
                <$key>::from_bytes_validated;
        )+};
    }
    lent!(MlKem768DecapsKey, MlKem1024DecapsKey);
    let _: fn(&[u8], crate::kdf::Password<'_>) -> Result<SecretBytes, pbes2::Error> =
        pbes2::decrypt;
    let _: fn(&str, crate::kdf::Password<'_>) -> Result<SecretBytes, pbes2::Error> =
        pbes2::decrypt_pem;
}

fn raw_identifier(oid: Oid<'_>, parameters: &[u8]) -> Vec<u8> {
    encode_sequence(&[encode_oid(oid), parameters.to_vec()].concat())
}
