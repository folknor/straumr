use crate::der::{AlgorithmIdentifier, Error, Reader};

/// A borrowed `SubjectPublicKeyInfo` of a key of any kind. Only its framing has been checked:
/// [`AnyPublicKey::from_spki_der`](super::AnyPublicKey::from_spki_der) reads the key.
#[derive(Clone, Copy)]
pub struct SubjectPublicKeyInfo<'a> {
    /// What kind of key it is.
    algorithm: AlgorithmIdentifier<'a>,
    /// The content of the `subjectPublicKey` BIT STRING without its count of unused bits,
    /// which is zero. The `issuerKeyHash` of OCSP (RFC 6960 §4.1.1) and a key identifier by
    /// method 1 (RFC 5280 §4.2.1.2) hash these bytes.
    key: &'a [u8],
    key_position: usize,
}

impl core::fmt::Debug for SubjectPublicKeyInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubjectPublicKeyInfo")
            .field("algorithm", &self.algorithm)
            .field("key_bytes", &self.key.len())
            .finish()
    }
}

impl<'a> SubjectPublicKeyInfo<'a> {
    pub const fn algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.algorithm
    }
    /// Original octets following the zero unused-bit count. Hash these directly
    /// for OCSP and key identifiers, since re-encoding may change the key.
    pub const fn key(&self) -> &'a [u8] {
        self.key
    }

    pub(super) fn bits(&self) -> Reader<'a> {
        Reader::at(self.key, self.key_position, true)
    }

    /// Reads one that is all there is in `der`. Nothing may follow the outer SEQUENCE: a
    /// trailing byte after a well-formed one is not DER (Wycheproof `InvalidAsn`).
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut spki = Reader::key(der).into_sequence()?;
        let algorithm = AlgorithmIdentifier::read(&mut spki)?;
        let key = spki.read_bit_string()?;
        let key_position = spki.position() - key.len();
        spki.finish()?;
        Ok(Self {
            algorithm,
            key,
            key_position,
        })
    }
}

#[test]
fn debug_omits_payloads() {
    let bytes = [219; 4096];
    let oid = crate::der::Oid::from_body(&[1; 100]).unwrap();
    let info = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::new(oid),
        key: &bytes,
        key_position: 0,
    };
    let text = alloc::format!("{info:?} {info:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}
