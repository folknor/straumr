//! PKCS#8 private keys, the `OneAsymmetricKey` of RFC 5958.
//!
//! Every key type here is read from the same envelope, by the same rules:
//!
//! * RFC 5958 §2 gives version 0 (v1) to a structure without a `publicKey` and version 1 (v2)
//!   to one with it, and that is how keys are written here. A `publicKey` in v1 is malformed.
//! * A v2 structure without a `publicKey` breaks that rule too, and is read all the same.
//!   Some software wrote RSA, EC and X25519 keys like that, the PHP library
//!   `spomky-labs/pki-framework` for one, and OpenSSL reads them. There is in it exactly what a
//!   v1 structure would have, so it is the same key, and nothing in the file goes unread. The
//!   price is that a `publicKey` which somebody dropped on the way is not missed.
//! * The `publicKey` has the IMPLICIT tag of RFC 5958, and the reader of the key compares it
//!   with that of the private key.
//! * Attributes may be there. Their framing and order are checked, and nothing else. What
//!   they say, such as a key usage or a certificate, is not enforced, and is gone when the
//!   key is written again.
//!
//! An encrypted key is in the envelope of [`super::pbes2`].
//!
//! A key is written as [`SecretBytes`] or [`SecretPem`](crate::SecretPem), which wipe
//! themselves, whatever its type.

use crate::der::{AlgorithmIdentifier, Error, Reader, tag};
use crate::secret::SecretBytes;

/// What is in the envelope. The octets of the private key stay in the caller's buffer until
/// the reader for the algorithm imports them.
///
/// It says nothing of the version, of attributes or of tags, since [`parse`](Self::parse)
/// alone decides over them. A reader looks at the algorithm, then at its parameters and then
/// at the keys.
pub(super) struct PrivateKeyInfo<'a> {
    algorithm: AlgorithmIdentifier<'a>,
    private_key: &'a [u8],
    key_position: usize,
    public_key: Option<&'a [u8]>,
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static PARSES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl<'a> PrivateKeyInfo<'a> {
    pub(super) const fn algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.algorithm
    }
    // No algorithm importer receives the optional public field. Bind it
    // after decoding, including for keys opened under PBES2.
    pub(super) fn bind(
        &self,
        key: super::AnyPrivateKey,
        origin: super::KeyOrigin,
    ) -> Result<super::LoadedPrivateKey, super::PrivateKeyError> {
        if self
            .public_key
            .is_some_and(|bits| !key.public_key().matches_bits(bits))
        {
            return Err(super::PrivateKeyError::PublicKeyMismatch);
        }
        Ok(super::LoadedPrivateKey { key, origin })
    }
    #[cfg(test)]
    pub(super) const fn public_key(&self) -> Option<&'a [u8]> {
        self.public_key
    }
    pub(super) fn inner(&self) -> Reader<'a> {
        Reader::at(self.private_key, self.key_position, true)
    }
    #[cfg(test)]
    pub(super) const fn private_key(&self) -> &'a [u8] {
        self.private_key
    }

    pub(super) fn parse(der: &'a [u8]) -> Result<Self, Error> {
        #[cfg(test)]
        PARSES.set(PARSES.get() + 1);
        let mut seq = Reader::key(der).into_sequence()?;
        let version = seq.position();
        let v2 = match seq.read_unsigned_integer()?.body() {
            [0] => false,
            [1] => true,
            _ => {
                return Err(Error::invalid(
                    version,
                    tag::INTEGER,
                    crate::der::Fault::Pkcs8Version,
                ));
            }
        };
        let algorithm = AlgorithmIdentifier::read(&mut seq)?;
        let private_key = seq.read_octet_string()?;
        let key_position = seq.position() - private_key.len();
        if seq.peek_tag() == Some(tag::context::<0>()) {
            // [0] IMPLICIT SET OF Attribute. Values have open types, but
            // their TLV framing and both SET orderings are still DER.
            let mut attributes = seq.read_tagged_set_of(tag::context::<0>())?;
            while !attributes.is_empty() {
                let mut attribute = attributes.read_sequence()?;
                attribute.read_oid()?;
                let position = attribute.position();
                if attribute.read_set_of()?.is_empty() {
                    return Err(Error::invalid(
                        position,
                        tag::SET,
                        crate::der::Fault::Contents,
                    ));
                }
                attribute.finish()?;
            }
        }
        // Some software writes v2 without a publicKey (see the module). Only the end of the
        // structure says that there is none: a field that cannot be read is an error.
        let public_key = if v2 && !seq.is_empty() {
            Some(seq.read_implicit_bits(tag::context_primitive::<1>())?)
        } else {
            None
        };
        seq.finish()?;
        Ok(Self {
            algorithm,
            private_key,
            key_position,
            public_key,
        })
    }
}

/// Writes version 1 of the structure, without attributes and without the public key.
///
/// `algorithm` is a whole encoded `AlgorithmIdentifier`, and `private_key` is what goes into the
/// `privateKey` OCTET STRING, in the format that this algorithm has for it.
///
/// Every buffer with the key in it is allocated once, at its size, and wiped.
pub(crate) fn encode(
    algorithm: &crate::der::Encoded,
    private_key: &crate::der::SecretElement,
) -> SecretBytes {
    use crate::der::{Encoded, SecretWriter};
    let key = SecretWriter::tlv(tag::Tag::OCTET_STRING, private_key.as_ref());
    SecretWriter::sequence(&[
        (&Encoded::integer(&[0])).into(),
        algorithm.into(),
        (&key).into(),
    ])
    .into_bytes()
}

/// Gives a type with a `to_pkcs8_der` the other forms of the same export.
macro_rules! pkcs8_writers {
    ($key:ty) => {
        impl $key {
            /// Encodes the key as an unencrypted PKCS#8 PEM document
            /// (`-----BEGIN PRIVATE KEY-----`, RFC 7468), with
            /// [`to_pkcs8_der`](Self::to_pkcs8_der) in it.
            pub fn to_pkcs8_pem(&self) -> $crate::SecretPem {
                $crate::der::pem_encode_secret(
                    $crate::keys::PrivateFormat::Pkcs8.label(),
                    &self.to_pkcs8_der(),
                )
            }

            /// Encrypts [`to_pkcs8_der`](Self::to_pkcs8_der) under PBES2 (RFC 5958 §3 and
            /// RFC 8018 §6.2) with these parameters, and returns the DER of the
            /// `EncryptedPrivateKeyInfo`. Errors as
            /// [`pbes2::encrypt`]($crate::keys::pbes2::encrypt). It is read with
            /// [`AnyPrivateKey`]($crate::keys::AnyPrivateKey).
            pub fn to_pkcs8_der_encrypted(
                &self,
                password: $crate::kdf::Password<'_>,
                params: &$crate::keys::pbes2::Pbes2Params,
                rng: &mut impl $crate::rng::CryptoRng,
            ) -> Result<alloc::vec::Vec<u8>, $crate::keys::pbes2::EncryptError> {
                $crate::keys::pbes2::encrypt(
                    $crate::keys::pbes2::Plaintext(&self.to_pkcs8_der()),
                    password,
                    params,
                    rng,
                )
            }

            /// [`to_pkcs8_der_encrypted`](Self::to_pkcs8_der_encrypted) as a PEM document
            /// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`, RFC 7468 §11).
            pub fn to_pkcs8_pem_encrypted(
                &self,
                password: $crate::kdf::Password<'_>,
                params: &$crate::keys::pbes2::Pbes2Params,
                rng: &mut impl $crate::rng::CryptoRng,
            ) -> Result<alloc::string::String, $crate::keys::pbes2::EncryptError> {
                $crate::keys::pbes2::encrypt_pem(
                    $crate::keys::pbes2::Plaintext(&self.to_pkcs8_der()),
                    password,
                    params,
                    rng,
                )
            }
        }
    };
}
pub(super) use pkcs8_writers;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{
        encode_context, encode_integer, encode_octet_string, encode_sequence, encode_tlv,
    };

    #[test]
    fn pkcs8_attribute_framing_and_order() {
        let parse = |attrs: &[u8]| {
            let body = [
                encode_integer(&[0]),
                crate::der::algorithm_identifier(
                    crate::algorithm_oid::ID_ED25519,
                    crate::der::Parameters::Absent,
                ),
                encode_octet_string(&[0; 32]),
                encode_context::<0>(attrs),
            ]
            .concat();
            PrivateKeyInfo::parse(&encode_sequence(&body)).is_ok()
        };
        let attribute = |id: u8, values: &[u8]| {
            let id = encode_tlv(tag::Tag::OID, &[0x2a, id]);
            encode_sequence(&[id, encode_tlv(tag::Tag::SET, values)].concat())
        };
        let first = attribute(1, &encode_integer(&[1]));
        let second = attribute(2, &encode_integer(&[1]));
        assert!(parse(&[&first[..], &second[..]].concat()));
        assert!(!parse(&[second, first].concat()));
        assert!(!parse(&attribute(1, &[])));
        assert!(!parse(&attribute(
            1,
            &[encode_integer(&[2]), encode_integer(&[1])].concat()
        )));
        assert!(!parse(&[0x30, 0x01]));
        // A value can have a tag number that nothing here uses, in its one encoding.
        assert!(parse(&attribute(1, &[0x9f, 0x1f, 1, 0])));
        assert!(!parse(&attribute(1, &[0x9f, 0x1e, 1, 0])));
        assert!(!parse(&attribute(1, &[0x9f, 0x1f, 2, 0])));
        assert!(!parse(&[0x9f, 0x1f, 1, 0]));

        // Nobody reads what an attribute is, so any identifier will do that is one.
        let typed = |id: &[u8]| {
            let values = encode_tlv(tag::Tag::SET, &encode_integer(&[1]));
            parse(&encode_sequence(
                &[encode_tlv(tag::Tag::OID, id), values].concat(),
            ))
        };
        assert!(typed(crate::oid!(2, 25, u128::MAX).body()));
        assert!(typed(&[&[0x69, 0x81][..], &[0xff; 40], &[1]].concat()));
        assert!(!typed(&[0x69, 0x80, 1]));
    }
}
