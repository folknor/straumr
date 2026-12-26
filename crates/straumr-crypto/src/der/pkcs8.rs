//! Borrowed RFC 5958 OneAsymmetricKey. The private octets never leave the
//! caller's buffer until the algorithm-specific decoder imports the key.
pub mod pbes2;

use super::{Error, Oid, Reader, tag};

pub(crate) struct PrivateKeyInfo<'a> {
    pub(crate) alg_oid: Oid<'a>,
    pub(crate) alg_params: Option<&'a [u8]>,
    pub(crate) private_key: &'a [u8],
    pub(crate) public_key: Option<&'a [u8]>,
    pub(crate) v2: bool,
}

impl<'a> PrivateKeyInfo<'a> {
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut seq = Reader::only_sequence(der)?;
        let v2 = match seq.read_unsigned_integer_bytes()? {
            [0] => false,
            [1] => true,
            _ => return Err(Error::Malformed),
        };
        let mut alg = seq.read_sequence()?;
        let alg_oid = alg.read_oid()?;
        let alg_params = (!alg.is_empty()).then(|| alg.read_element()).transpose()?;
        alg.finish()?;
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
        // RFC 5958 uses an implicit BIT STRING. Also recognize the explicit
        // spelling used by some EC encoders, with the same alignment check.
        let public_key = match seq.peek_tag() {
            Some(t) if v2 && t == tag::context_primitive(1) => Some(seq.read_implicit_bits(t)?),
            Some(t) if v2 && t == tag::context(1) => {
                let mut inner = Reader::new(seq.read_tlv(t)?);
                let bits = inner.read_bit_string()?;
                inner.finish()?;
                Some(bits)
            }
            _ => None,
        };
        seq.finish()?;
        Ok(Self {
            alg_oid,
            alg_params,
            private_key,
            public_key,
            v2,
        })
    }

    /// RFC 8410 §3 forbids parameters and §7 wraps the raw key once more.
    pub(crate) fn curve_private_key(&self, oid: Oid<'_>) -> Result<&'a [u8; 32], Error> {
        if self.alg_oid != oid || self.alg_params.is_some() {
            return Err(Error::Malformed);
        }
        let mut inner = Reader::new(self.private_key);
        let secret = inner.read_octet_string()?;
        inner.finish()?;
        secret.try_into().map_err(|_| Error::Malformed)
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
    use crate::der::{encode_integer, encode_octet_string, encode_oid, encode_sequence};
    use crate::zeroize::Zeroizing;
    let version = encode_integer(&[0]);
    let algid = encode_sequence(&encode_oid(oid));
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
        encode_context, encode_integer, encode_octet_string, encode_oid, encode_sequence,
        encode_tlv,
    };

    #[test]
    fn pkcs8_attribute_framing_and_order() {
        let parse = |attrs: &[u8]| {
            let body = [
                encode_integer(&[0]),
                encode_sequence(&encode_oid(crate::oid!(1, 3, 101, 112))),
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
