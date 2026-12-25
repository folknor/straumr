//! FIPS 204 bit strings and the RFC 9881 containers.
use super::*;
use crate::der::{self, Reader, tag};

impl Poly {
    // Every encoded polynomial has 256 fields and no partial final byte.
    // At most seven residual bits plus a 20-bit field fit in one word.
    pub(super) fn pack(&self, out: &mut [u8], offset: Option<i32>) {
        let width = out.len() / 32;
        let (mut acc, mut bits, mut index) = (0u32, 0, 0);
        for &x in &self.0 {
            let value = offset.map_or(x, |b| b - x);
            acc |= value.cast_unsigned() << bits;
            bits += width;
            while bits >= 8 {
                out[index] = acc as u8;
                index += 1;
                acc >>= 8;
                bits -= 8;
            }
        }
    }

    pub(super) fn unpack(&mut self, input: &[u8], offset: i32) {
        let width = input.len() / 32;
        let (mut acc, mut bits, mut index) = (0i32, 0, 0);
        for x in &mut self.0 {
            while bits < width {
                acc |= i32::from(input[index]) << bits;
                index += 1;
                bits += 8;
            }
            *x = offset - (acc & ((1 << width) - 1));
            acc >>= width;
            bits -= width;
        }
    }
}

impl ParameterSet {
    pub(crate) const fn oid(self) -> &'static [u64] {
        match self {
            Self::MlDsa44 => &[2, 16, 840, 1, 101, 3, 4, 3, 17],
            Self::MlDsa65 => &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            Self::MlDsa87 => &[2, 16, 840, 1, 101, 3, 4, 3, 19],
        }
    }

    pub(crate) fn from_oid(oid: &[u64]) -> Option<Self> {
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|set| set.oid() == oid)
    }

    pub(super) fn algorithm(self) -> Vec<u8> {
        der::encode_sequence(&der::oid_tlv(self.oid()))
    }

    fn read(seq: &mut Reader<'_>) -> Result<Self, der::Error> {
        let mut alg = seq.read_sequence()?;
        let oid = der::parse_oid(alg.read_oid()?)?;
        alg.finish()?;
        Self::from_oid(&oid).ok_or(der::Error::Malformed)
    }
}

fn sequence(bytes: &[u8]) -> Result<Reader<'_>, der::Error> {
    let mut outer = Reader::new(bytes);
    let seq = outer.read_sequence()?;
    outer.finish()?;
    Ok(seq)
}

impl PublicKey {
    /// Encodes an RFC 9881 SubjectPublicKeyInfo with absent parameters.
    pub fn to_spki_der(&self) -> Vec<u8> {
        der::encode_sequence(
            &[
                self.set.algorithm(),
                der::encode_bit_string(self.as_bytes()),
            ]
            .concat(),
        )
    }
    /// Decodes a complete RFC 9881 SubjectPublicKeyInfo.
    pub fn from_spki_der(bytes: &[u8]) -> Result<Self, der::Error> {
        let mut seq = sequence(bytes)?;
        let set = ParameterSet::read(&mut seq)?;
        let key = seq.read_bit_string()?;
        seq.finish()?;
        Self::from_bytes(set, key).map_err(|_| der::Error::Malformed)
    }
}

impl PrivateKey {
    /// RFC 9881 seed form when possible, expanded form otherwise.
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        type Secret = Zeroizing<Vec<u8>>;
        let inner = match self.seed() {
            Some(seed) => Secret::der_tlv(tag::context_primitive(0), seed),
            None => Secret::der_tlv(tag::OCTET_STRING, self.expanded_bytes()),
        };
        let wrapped = Secret::der_tlv(tag::OCTET_STRING, &inner);
        let body = Secret::der_concat(&[
            &der::encode_integer(&[0]),
            &self.parameter_set().algorithm(),
            &wrapped,
        ]);
        Secret::der_tlv(tag::SEQUENCE, &body)
    }

    /// Imports RFC 9881 seed, expanded or both. Requires absent parameters,
    /// no attributes, and version 0 without a public key or version 1 with
    /// an implicit, matching public key. See [Self::from_expanded_bytes].
    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, der::Error> {
        use der::Error::Malformed;
        let mut seq = sequence(bytes)?;
        let version = seq.read_unsigned_integer_bytes()?;
        let set = ParameterSet::read(&mut seq)?;
        let mut inner = Reader::new(seq.read_octet_string()?);
        let public = match version {
            [0] => None,
            [1] => match seq.read_tlv(tag::context_primitive(1))? {
                [0, pk @ ..] => Some(pk),
                _ => return Err(Malformed),
            },
            _ => return Err(Malformed),
        };
        seq.finish()?;
        let (kind, value) = inner.read_any()?;
        inner.finish()?;
        let key = match kind {
            t if t == tag::context_primitive(0) => {
                Self::from_seed(set, value.try_into().map_err(|_| Malformed)?)
            }
            tag::OCTET_STRING => Self::from_expanded_bytes(set, value).map_err(|_| Malformed)?,
            tag::SEQUENCE => {
                let mut pair = Reader::new(value);
                let seed = pair
                    .read_octet_string()?
                    .try_into()
                    .map_err(|_| Malformed)?;
                let expanded = pair.read_octet_string()?;
                pair.finish()?;
                let key = Self::from_seed(set, seed);
                key.check_expanded(expanded).map_err(|_| Malformed)?;
                key
            }
            _ => return Err(Malformed),
        };
        if public.is_some_and(|pk| pk != key.public_key().as_bytes()) {
            return Err(Malformed);
        }
        Ok(key)
    }
}
