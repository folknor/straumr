use super::{CurveId, EcdsaPrivateKey, Error, SecretBytes};
/// Checks the OPTIONAL `[1] EXPLICIT BIT STRING` publicKey of a SEC1
/// `ECPrivateKey` against the scalar that was just parsed, consuming it when
/// present.
///
/// A private key whose embedded public key belongs to a *different* scalar is
/// not a key at all: whichever half the application reads, the other half is
/// wrong, and a signature made with `d` would be checked against a public key
/// nobody holds. Reject it at parse time instead of letting the mismatch
/// surface as an unverifiable signature later.
fn check_embedded_public_key(
    seq: &mut crate::der::Reader<'_>,
    key: &EcdsaPrivateKey,
) -> Result<(), Error> {
    use crate::der::{Reader, tag};
    if seq.peek_tag() != Some(tag::context::<1>()) {
        // Absent: the field is OPTIONAL, so this is a perfectly good key.
        return Ok(());
    }
    let field = seq.read_tlv(tag::context::<1>())?;
    let mut pr = Reader::new(field);
    let bits = pr.read_bit_string()?;
    pr.finish()?;
    check_public_point(key, bits)
}

fn check_public_point(key: &EcdsaPrivateKey, bits: &[u8]) -> Result<(), Error> {
    // A point has these two encodings and no other, so whatever else is there is not
    // the public key of this scalar, be it a point or not.
    let point = key.public_key();
    if bits == point.to_sec1() || bits == point.compressed_sec1() {
        Ok(())
    } else {
        Err(Error::PublicKeyMismatch)
    }
}

/// SEC1 `ECPrivateKey` DER (`EC PRIVATE KEY`), the format OpenSSL emits for
/// EC keys.
impl EcdsaPrivateKey {
    /// Encodes a SEC1 `ECPrivateKey` with the named-curve OID and public key.
    pub fn to_sec1_der(&self) -> SecretBytes {
        use crate::der::{encode_bit_string, encode_context, encode_integer, tag};
        let scalar = crate::der::SecretWriter::tlv(tag::OCTET_STRING, &self.to_bytes());
        // parameters [0] EXPLICIT ECParameters.
        let params = encode_context::<0>(&self.curve().to_ec_parameters_der());
        // publicKey [1] EXPLICIT BIT STRING (uncompressed SEC1 point).
        let pubkey = encode_context::<1>(&encode_bit_string(&self.public_key().to_sec1()));
        let body =
            crate::der::SecretWriter::concat(&[&encode_integer(&[1]), &scalar, &params, &pubkey]);
        crate::der::SecretWriter::tlv(tag::SEQUENCE, &body)
    }

    /// Parses a SEC1 `ECPrivateKey` DER structure. The parameters are a
    /// supported named curve, or explicit ones (see [`CurveId::from_ec_parameters_der`]).
    ///
    /// The version must be `ecPrivkeyVer1` (1) and the private scalar in
    /// `[1, n-1]`. RFC 5915 writes it in exactly
    /// [the curve's order width](CurveId::order_len), and so does
    /// [`to_sec1_der`](Self::to_sec1_der), but a scalar with leading zero
    /// octets missing or in excess is read too: OpenSSL left them out until
    /// 2015. The optional `[1]` publicKey must match the scalar. Trailing
    /// data after the structure is rejected.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
        Self::parse_sec1(der, None)
    }

    // PKCS#8 can supply the curve when the inner ECPrivateKey omits it.
    pub(crate) fn parse_sec1(der: &[u8], outer_curve: Option<CurveId>) -> Result<Self, Error> {
        use crate::der::{Reader, tag};
        let mut outer = Reader::new(der);
        let mut seq = outer.read_sequence()?;
        outer.finish()?;
        // version: ecPrivkeyVer1 (RFC 5915 §3).
        if seq.read_unsigned_integer()?.body() != [1] {
            return Err(Error::Sec1Version);
        }
        let priv_bytes = seq.read_octet_string()?;
        let curve = if seq.peek_tag() == Some(tag::context::<0>()) {
            let params = seq.read_tlv(tag::context::<0>())?;
            let inner = CurveId::from_ec_parameters_der(
                crate::ec::EcParameterFormat::NamedOrExplicit,
                params,
            )?;
            if outer_curve.is_some_and(|outer| outer != inner) {
                return Err(Error::ConflictingCurves);
            }
            inner
        } else {
            outer_curve.ok_or(Error::MissingCurve)?
        };
        // RFC 5915 §3 fixes the OCTET STRING at the order's width, but the
        // width is not checked. OpenSSL dropped leading zero octets until
        // 2015 (its commit 30cd4ff), which shortened one P-256 key in 256
        // and every other P-521 key. OpenSSL, BoringSSL and Go read any
        // width for that reason. `from_bytes` checks the value.
        let key = Self::from_bytes(curve, priv_bytes)?;
        check_embedded_public_key(&mut seq, &key)?;
        seq.finish()?;
        Ok(key)
    }
}
