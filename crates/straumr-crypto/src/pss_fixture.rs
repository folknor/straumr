//! Raw fixture fields allow absent defaults, explicit defaults and damaged parameters.
use alloc::vec::Vec;
use straumr_crypto::{
    algorithm_oid,
    der::{
        Oid, encode_bit_string, encode_context, encode_integer, encode_null, encode_oid,
        encode_sequence,
    },
};

pub(crate) fn identifier(params: &[u8]) -> Vec<u8> {
    encode_sequence(&[encode_oid(algorithm_oid::ID_RSASSA_PSS), params.to_vec()].concat())
}

pub(crate) fn spki(pkcs1: &[u8], params: &[u8]) -> Vec<u8> {
    encode_sequence(&[identifier(params), encode_bit_string(pkcs1)].concat())
}

pub(crate) fn params(
    hash: Oid<'_>,
    mask: Option<Oid<'_>>,
    salt: Option<u8>,
    trailer: Option<u8>,
) -> Vec<u8> {
    let digest = |h| encode_sequence(&[encode_oid(h), encode_null()].concat());
    let mut fields = encode_context::<0>(&digest(hash));
    if let Some(mask) = mask {
        let mgf = encode_sequence(&[encode_oid(algorithm_oid::ID_MGF1), digest(mask)].concat());
        fields.extend(encode_context::<1>(&mgf));
    }
    if let Some(salt) = salt {
        fields.extend(encode_context::<2>(&encode_integer(&[salt])));
    }
    if let Some(trailer) = trailer {
        fields.extend(encode_context::<3>(&encode_integer(&[trailer])));
    }
    encode_sequence(&fields)
}
