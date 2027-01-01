use super::{CurveId, EcdsaSignature, Vec};
/// DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` - the form used
/// by TLS and X.509.
impl EcdsaSignature {
    /// Encodes the signature as a DER `Ecdsa-Sig-Value`.
    pub fn to_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        encode_sequence(&self.components().map(|half| encode_integer(&half)).concat())
    }

    /// Decodes a strict DER signature with both components in `[1, n-1]`,
    /// where `n` is the order of the given curve. What is not valid DER is
    /// [`crate::ec::SignatureError::Der`].
    pub fn from_der(der: &[u8], curve: CurveId) -> Result<Self, crate::ec::SignatureError> {
        use crate::der::Reader;
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence()?;
        let r = seq.read_unsigned_integer()?.body();
        let s = seq.read_unsigned_integer()?.body();
        seq.finish()?;
        reader.finish()?;
        // Only now, so that broken DER is told before a number out of range.
        Self::from_components(curve, r, s)
    }
}
