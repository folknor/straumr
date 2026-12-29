//! FIPS 204 bit strings and the RFC 9881 containers.
#![forbid(clippy::cast_possible_truncation)]

use super::*;
use crate::der::{self, AlgorithmIdentifier, Oid, Reader, pkcs8::PrivateKeyInfo, tag};
use crate::keys::SubjectPublicKeyInfo;

impl Poly {
    pub(super) fn pack_t1(&self, out: &mut [u8]) {
        self.pack(out, T1_BITS, None);
    }

    pub(super) fn unpack_negated_t1(&mut self, input: &[u8]) {
        self.unpack(input, T1_BITS, 0);
    }

    pub(super) fn pack_t0(&self, out: &mut [u8]) {
        self.pack(out, ROUND_BITS, Some(LOW_OFFSET));
    }

    pub(super) fn pack_noise(&self, out: &mut [u8], eta: Eta) {
        self.pack(out, eta.bits(), Some(eta.value()));
    }

    pub(super) fn unpack_noise(&mut self, input: &[u8], eta: Eta) {
        self.unpack(input, eta.bits(), eta.value());
    }

    pub(super) fn pack_z(&self, out: &mut [u8], p: Params) {
        self.pack(out, p.z_bits, Some(p.gamma1()));
    }

    pub(super) fn unpack_z(&mut self, input: &[u8], p: Params) {
        self.unpack(input, p.z_bits, p.gamma1());
    }

    pub(super) fn pack_w1(&self, out: &mut [u8], p: Params) {
        self.pack(out, p.gamma2.bits(), None);
    }

    // Every encoded polynomial has 256 fields and no partial final byte.
    // At most seven residual bits plus a 20-bit field fit in one word.
    fn pack(&self, out: &mut [u8], width: usize, offset: Option<i32>) {
        assert_eq!(out.len(), N * width / 8);
        let (mut acc, mut bits, mut index) = (0u32, 0, 0);
        for &x in &self.0 {
            let value = offset.map_or(x, |b| b - x);
            acc |= value.cast_unsigned() << bits;
            bits += width;
            while bits >= 8 {
                out[index] = acc.to_le_bytes()[0];
                index += 1;
                acc >>= 8;
                bits -= 8;
            }
        }
    }

    fn unpack(&mut self, input: &[u8], width: usize, offset: i32) {
        assert_eq!(input.len(), N * width / 8);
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
    /// The set that this identifier names, if it is one of them.
    pub fn from_oid(oid: Oid<'_>) -> Option<Self> {
        Self::ALL.iter().copied().find(|set| set.oid() == oid)
    }

    pub(super) fn algorithm(self) -> Vec<u8> {
        der::algorithm_identifier(self.oid(), false)
    }

    // Parameters are a fault only where the algorithm is one of ours: others have some.
    fn from_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
        let set = Self::from_oid(algorithm.oid()).ok_or(Error::UnexpectedAlgorithm)?;
        algorithm.no_parameters()?;
        Ok(set)
    }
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
    /// Decodes a complete RFC 9881 SubjectPublicKeyInfo. A key of another algorithm is
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_spki_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_spki(&SubjectPublicKeyInfo::from_der(bytes)?)
    }

    pub(crate) fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, Error> {
        let set = ParameterSet::from_algorithm(&spki.algorithm)?;
        Self::from_bytes(set, spki.key)
    }
}

crate::der::pkcs8::pkcs8_writers!(PrivateKey);

impl PrivateKey {
    /// RFC 9881 seed form when possible, expanded form otherwise.
    pub fn to_pkcs8_der(&self) -> crate::SecretBytes {
        let inner = match self.seed() {
            Some(seed) => Zeroizing::der_tlv(tag::context_primitive(0), seed),
            None => Zeroizing::der_tlv(tag::OCTET_STRING, self.expanded_bytes()),
        };
        der::pkcs8::encode(&self.parameter_set().algorithm(), &inner)
    }

    /// Imports the seed, the expanded key or both from the PKCS#8 structure of
    /// RFC 9881 (see [`der::pkcs8`]). The algorithm has no parameters, and any
    /// other than ML-DSA is [`Error::UnexpectedAlgorithm`]. A public key beside
    /// the private one has to be its own. See [Self::from_expanded_bytes].
    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_pkcs8_info(&PrivateKeyInfo::parse(bytes)?)
    }

    /// Imports a PKCS#8 PEM document (`-----BEGIN PRIVATE KEY-----`), as
    /// [`from_pkcs8_der`](Self::from_pkcs8_der).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        Self::from_pkcs8_der(&der::pem_decode_secret(pem, der::PemLabel::PrivateKey)?)
    }

    pub(crate) fn from_pkcs8_info(info: &PrivateKeyInfo<'_>) -> Result<Self, Error> {
        let set = ParameterSet::from_algorithm(&info.algorithm)?;
        let seed = |bytes: &[u8]| -> Result<Self, Error> {
            let seed = bytes.try_into().map_err(|_| Error::InvalidKey)?;
            Ok(Self::from_seed(set, seed))
        };
        let mut inner = Reader::new(info.private_key);
        let (kind, value) = inner.read_any()?;
        inner.finish()?;
        let key = match kind {
            t if t == tag::context_primitive(0) => seed(value)?,
            tag::OCTET_STRING => Self::from_expanded_bytes(set, value)?,
            tag::SEQUENCE => {
                let mut pair = Reader::new(value);
                let short = pair.read_octet_string()?;
                let expanded = pair.read_octet_string()?;
                pair.finish()?;
                let key = seed(short)?;
                key.check_expanded(expanded)?;
                key
            }
            _ => return Err(der::Error::Malformed.into()),
        };
        if info
            .public_key
            .is_some_and(|public| public != key.public_key().as_bytes())
        {
            return Err(Error::InvalidKey);
        }
        Ok(key)
    }
}
