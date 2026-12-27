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
//! An encrypted key is in the envelope of [`pbes2`].
pub mod pbes2;

use super::{AlgorithmIdentifier, Error, Oid, Reader, tag};

/// What is in the envelope. The octets of the private key stay in the caller's buffer until
/// the reader for the algorithm imports them.
///
/// It says nothing of the version, of attributes or of tags, since [`parse`](Self::parse)
/// alone decides over them. A reader looks at the algorithm, then at its parameters and then
/// at the keys.
pub(crate) struct PrivateKeyInfo<'a> {
    pub(crate) algorithm: AlgorithmIdentifier<'a>,
    pub(crate) private_key: &'a [u8],
    pub(crate) public_key: Option<&'a [u8]>,
}

impl<'a> PrivateKeyInfo<'a> {
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut seq = Reader::only_sequence(der)?;
        let v2 = match seq.read_unsigned_integer_bytes()? {
            [0] => false,
            [1] => true,
            _ => return Err(Error::Malformed),
        };
        let algorithm = AlgorithmIdentifier::read(&mut seq)?;
        let private_key = seq.read_octet_string()?;
        if seq.peek_tag() == Some(tag::context(0)) {
            // [0] IMPLICIT SET OF Attribute. Values have open types, but
            // their TLV framing and both SET orderings are still DER.
            let mut attributes = seq.read_tagged_set_of(tag::context(0))?;
            while !attributes.is_empty() {
                let mut attribute = attributes.read_sequence()?;
                attribute.read_oid()?;
                if attribute.read_set_of()?.is_empty() {
                    return Err(Error::Malformed);
                }
                attribute.finish()?;
            }
        }
        // Some software writes v2 without a publicKey (see the module). Only the end of the
        // structure says that there is none: a field that cannot be read is an error.
        let public_key = if v2 && !seq.is_empty() {
            Some(seq.read_implicit_bits(tag::context_primitive(1))?)
        } else {
            None
        };
        seq.finish()?;
        Ok(Self {
            algorithm,
            private_key,
            public_key,
        })
    }
}

/// Encodes an RFC 8410 §7 PKCS#8 v1 `OneAsymmetricKey` for the algorithm
/// `oid` (which takes no parameters) around the raw private key `secret`.
///
/// Every intermediate that holds `secret` - the `CurvePrivateKey` OCTET
/// STRING, the `privateKey` OCTET STRING wrapping it, and the concatenated
/// body - is wiped on drop, and the body is allocated at its final size so
/// no growth leaves an unwiped copy behind; only the returned encoding
/// outlives the call.
pub(crate) fn encode_curve_private_key(oid: Oid<'_>, secret: &[u8]) -> alloc::vec::Vec<u8> {
    use crate::der::{algorithm_identifier, encode_integer, encode_octet_string, encode_sequence};
    use crate::zeroize::Zeroizing;
    let version = encode_integer(&[0]);
    let algid = algorithm_identifier(oid, false);
    // privateKey is an OCTET STRING wrapping the CurvePrivateKey OCTET STRING.
    let curve_key = Zeroizing::new(encode_octet_string(secret));
    let privkey = Zeroizing::new(encode_octet_string(&curve_key));
    let mut body = Zeroizing::new(alloc::vec::Vec::with_capacity(
        version.len() + algid.len() + privkey.len(),
    ));
    for part in [&version[..], &algid[..], &privkey[..]] {
        body.extend_from_slice(part);
    }
    encode_sequence(&body)
}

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
                crate::der::algorithm_identifier(crate::oid!(1, 3, 101, 112), false),
                encode_octet_string(&[0; 32]),
                encode_context(0, attrs),
            ]
            .concat();
            PrivateKeyInfo::parse(&encode_sequence(&body)).is_ok()
        };
        let attribute = |id: u8, values: &[u8]| {
            let id = encode_tlv(tag::OID, &[0x2a, id]);
            encode_sequence(&[id, encode_tlv(tag::SET, values)].concat())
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
            let values = encode_tlv(tag::SET, &encode_integer(&[1]));
            parse(&encode_sequence(
                &[encode_tlv(tag::OID, id), values].concat(),
            ))
        };
        assert!(typed(crate::oid!(2, 25, u128::MAX).body()));
        assert!(typed(&[&[0x69, 0x81][..], &[0xff; 40], &[1]].concat()));
        assert!(!typed(&[0x69, 0x80, 1]));
    }
}
