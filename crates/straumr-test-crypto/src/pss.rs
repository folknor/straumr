//! Raw fixture fields allow absent defaults, explicit defaults and damaged parameters.
use straumr_crypto::{
    algorithm_oid,
    der::{
        Oid, encode_bit_string, encode_context, encode_integer, encode_null, encode_oid,
        encode_sequence,
    },
};

pub fn identifier(params: &[u8]) -> Vec<u8> {
    encode_sequence(&[encode_oid(algorithm_oid::ID_RSASSA_PSS), params.to_vec()].concat())
}

pub fn spki(pkcs1: &[u8], params: &[u8]) -> Vec<u8> {
    encode_sequence(&[identifier(params), encode_bit_string(pkcs1)].concat())
}

/// Both spellings of a digest identifier occur in certificates.
#[derive(Clone, Copy)]
pub enum Null {
    Present,
    Omitted,
}

fn digest(id: Oid<'_>, null: Null) -> Vec<u8> {
    let mut fields = encode_oid(id);
    if let Null::Present = null {
        fields.extend(encode_null());
    }
    encode_sequence(&fields)
}

pub fn hash_field(hash: Oid<'_>, null: Null) -> Vec<u8> {
    encode_context::<0>(&digest(hash, null))
}

pub fn mask_field(mask: Oid<'_>, null: Null) -> Vec<u8> {
    let mgf = encode_sequence(&[encode_oid(algorithm_oid::ID_MGF1), digest(mask, null)].concat());
    encode_context::<1>(&mgf)
}

pub fn params(
    hash: Oid<'_>,
    mask: Option<Oid<'_>>,
    salt: Option<u8>,
    trailer: Option<u8>,
) -> Vec<u8> {
    let mut fields = hash_field(hash, Null::Present);
    if let Some(mask) = mask {
        fields.extend(mask_field(mask, Null::Present));
    }
    if let Some(salt) = salt {
        fields.extend(encode_context::<2>(&encode_integer(&[salt])));
    }
    if let Some(trailer) = trailer {
        fields.extend(encode_context::<3>(&encode_integer(&[trailer])));
    }
    encode_sequence(&fields)
}
