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
    use crate::der::tag;
    if seq.peek_tag() != Some(tag::context::<1>()) {
        // Absent: the field is OPTIONAL, so this is a perfectly good key.
        return Ok(());
    }
    let mut pr = seq.read_nested(tag::context::<1>())?;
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
        self.sec1_element().into_bytes()
    }
    pub(crate) fn sec1_element(&self) -> crate::der::SecretElement {
        use crate::der::{Encoded, SecretWriter, tag};
        let scalar = SecretWriter::tlv(tag::Tag::OCTET_STRING, &self.to_bytes());
        let params = Encoded::oid(self.curve().named_curve_oid()).explicit::<0>();
        let pubkey = Encoded::bits(&self.public_key().to_sec1()).explicit::<1>();
        SecretWriter::sequence(&[
            (&Encoded::integer(&[1])).into(),
            (&scalar).into(),
            (&params).into(),
            (&pubkey).into(),
        ])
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
        Self::parse_sec1(crate::der::Reader::key(der), None)
    }

    // PKCS#8 can supply the curve when the inner ECPrivateKey omits it.
    pub(crate) fn parse_sec1(
        mut outer: crate::der::Reader<'_>,
        outer_curve: Option<CurveId>,
    ) -> Result<Self, Error> {
        use crate::der::tag;

        let mut seq = outer.read_sequence()?;
        outer.finish()?;
        // version: ecPrivkeyVer1 (RFC 5915 §3).
        if seq.read_unsigned_integer()?.body() != [1] {
            return Err(Error::Sec1Version);
        }
        let priv_bytes = seq.read_octet_string()?;
        let curve = if seq.peek_tag() == Some(tag::context::<0>()) {
            let params = seq.read_nested(tag::context::<0>())?;
            let inner =
                CurveId::read_parameters(crate::ec::EcParameterFormat::NamedOrExplicit, params)?;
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
