//! ECDSA and ECDH keys and ECDSA signatures on a curve that is known only once they
//! are read. Each holds a value of `super::values` for its curve, which has had its checks, so
//! the operations here pick the backend and check nothing but that two curves are the same.

use super::Error;
use super::curves::{CurveId, PointOn, SecretOn, SignatureOn, on_curve};
use super::ecdsa;
use super::values::{Affine, SecretScalar, Signature};
use crate::der::PemLabel;
use crate::hash::Digest;
use crate::rng::{CryptoRng, RngCore, RngError};
use crate::zeroize::{SecretBytes, SecretPem};
use alloc::vec::Vec;

/// A validated affine point for ECDSA verification or ECDH.
#[derive(Clone)]
pub struct EcPublicKey(PointOn);

/// An ECDSA private key, a number from 1 up to and without the order of its curve.
#[derive(Clone)]
pub struct EcdsaPrivateKey(SecretOn);

#[cfg(test)]
const _: () = <EcdsaPrivateKey as crate::secret_debug::Check<_>>::OK;

/// An ECDSA signature `(r, s)`. It is bound to the curve that it was read or made for, and
/// two on different curves are not equal.
#[derive(Clone, PartialEq, Eq)]
pub struct EcdsaSignature(SignatureOn);

/// An ECDH private key, a number as that of [`EcdsaPrivateKey`].
#[derive(Clone)]
pub struct EcdhPrivateKey(SecretOn);

#[cfg(test)]
const _: () = <EcdhPrivateKey as crate::secret_debug::Check<_>>::OK;

impl core::fmt::Debug for EcPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcPublicKey")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for EcdsaSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdsaSignature")
            .field("curve", &self.0.curve())
            .finish_non_exhaustive()
    }
}

/// A message digest tagged by the algorithm also used for RFC 6979.
pub struct Prehash<D: Digest>(D::Output);
impl<D: Digest> Prehash<D> {
    /// Computes the digest of a complete message.
    pub fn digest(message: &[u8]) -> Self {
        Self(D::digest(message))
    }
    /// The caller asserts that this value is the output of D on the intended
    /// message. Only its width can be established from an external digest.
    pub fn from_external(output: D::Output) -> Self {
        Self(output)
    }
}

fn read_secret(curve: CurveId, octets: &[u8]) -> Result<SecretOn, Error> {
    Ok(on_curve!(make curve => SecretOn,
        SecretScalar::from_be_bytes(octets).ok_or(Error::InvalidKey)?))
}

fn draw_secret<R: RngCore + CryptoRng>(curve: CurveId, rng: &mut R) -> Result<SecretOn, RngError> {
    Ok(on_curve!(make curve => SecretOn, SecretScalar::try_generate(rng)?))
}

fn public_key_of(secret: &SecretOn) -> EcPublicKey {
    EcPublicKey(on_curve!(with SecretOn(secret) => PointOn, |c, d| d.public_point(c)))
}

/// The compressed form of an uncompressed SEC1 point.
fn compressed(mut point: Vec<u8>) -> Vec<u8> {
    let width = point.len() / 2;
    point[0] = 2 | (point[2 * width] & 1);
    point.truncate(1 + width);
    point
}

impl EcPublicKey {
    /// Parses a SEC1 point on `curve`, accepting both the uncompressed form
    /// (`0x04 || X || Y`, `1 + 2·field_len` bytes) and the **compressed** form
    /// (`0x02`/`0x03 || X`, `1 + field_len` bytes), where the tag's low bit is
    /// the parity of `Y`. Compressed decoding recovers `Y` via the field square
    /// root. Both forms require the tag byte.
    ///
    /// Rejects a bad length/tag, an out-of-range coordinate, an off-curve point,
    /// or an abscissa with no square root. All supported curves have cofactor one.
    pub fn from_sec1(curve: CurveId, bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(
            on_curve!(make curve => PointOn, Affine::from_sec1(bytes)?),
        ))
    }

    /// Encodes the key as an uncompressed SEC1 point (`0x04 || X || Y`).
    pub fn to_sec1(&self) -> Vec<u8> {
        on_curve!(with PointOn(&self.0), |point| point.to_sec1())
    }

    /// Encodes the key as a PKIX `SubjectPublicKeyInfo` with the uncompressed point.
    pub(crate) fn to_spki_der(&self) -> Vec<u8> {
        self.spki_with_point(&self.to_sec1())
    }

    /// The same with the compressed point, the second RFC 5480 representation that a
    /// reader accepts.
    pub fn compressed_spki_der(&self) -> Vec<u8> {
        self.spki_with_point(&compressed(self.to_sec1()))
    }

    fn spki_with_point(&self, point: &[u8]) -> Vec<u8> {
        use crate::der::{encode_bit_string, encode_sequence};
        encode_sequence(
            &[
                crate::keys::Codec::ec(self.curve()),
                encode_bit_string(point),
            ]
            .concat(),
        )
    }

    /// The named curve this key belongs to.
    pub fn curve(&self) -> CurveId {
        self.0.curve()
    }

    /// Verifies `sig` over `msg`, hashing with `D`.
    pub fn verify<D: Digest>(&self, msg: &[u8], sig: &EcdsaSignature) -> Result<(), Error> {
        self.verify_prehash(&Prehash::<D>::digest(msg), sig)
    }

    /// Verifies `sig` over an already-computed message digest `prehash`. Unlike
    /// signing, verification only reduces
    /// `prehash` to the curve order's bit length. See
    /// [`EcdsaPrivateKey::sign_prehash`].
    pub fn verify_prehash<D: Digest>(
        &self,
        prehash: &Prehash<D>,
        sig: &EcdsaSignature,
    ) -> Result<(), Error> {
        self.verify_digest_bytes(prehash.0.as_ref(), sig)
    }
    fn verify_digest_bytes(&self, bytes: &[u8], sig: &EcdsaSignature) -> Result<(), Error> {
        on_curve!(both PointOn(&self.0), SignatureOn(&sig.0),
            |c, key, sig| ecdsa::verify(c, key, bytes, sig),
            else Err(Error::Verification))
    }
}

impl EcdsaPrivateKey {
    /// Creates a private key from a big-endian scalar on `curve`, checking it is
    /// in `[1, n-1]`.
    pub fn from_bytes(curve: CurveId, bytes: &[u8]) -> Result<Self, Error> {
        read_secret(curve, bytes).map(Self)
    }

    /// Generates a new private key on `curve` from `rng`. The RNG must be a
    /// cryptographically secure CSPRNG (see [`CryptoRng`]).
    ///
    /// Returns the entropy source's error on failure.
    /// Returns [`RngError::RetryLimitExceeded`] if all allowed draws are rejected.
    pub fn try_generate<R: RngCore + CryptoRng>(
        curve: CurveId,
        rng: &mut R,
    ) -> Result<Self, RngError> {
        draw_secret(curve, rng).map(Self)
    }

    /// The secret scalar `d` as a big-endian byte string of the curve's
    /// order width ([`CurveId::order_len`] bytes, e.g. 32 for P-256, 66
    /// for P-521), left-padded with zeros - the `privateKey` octets of a
    /// SEC1 `ECPrivateKey` and the input [`from_bytes`](Self::from_bytes)
    /// takes back.
    pub fn to_bytes(&self) -> SecretBytes {
        on_curve!(with SecretOn(&self.0), |d| d.to_be_bytes())
    }

    /// The named curve this key belongs to.
    pub fn curve(&self) -> CurveId {
        self.0.curve()
    }

    /// Derives the public key `d * G`.
    pub fn public_key(&self) -> EcPublicKey {
        public_key_of(&self.0)
    }

    /// Sign with the digest selected by this curve.
    pub fn sign_natural(&self, msg: &[u8]) -> Result<EcdsaSignature, RngError> {
        crate::with_digest!(self.curve().natural_hash(), D => self.sign::<D>(msg))
    }

    /// Signs `msg`, hashing with `D` and deriving the nonce per RFC 6979.
    pub fn sign<D: Digest>(&self, msg: &[u8]) -> Result<EcdsaSignature, RngError> {
        self.sign_prehash::<D>(&Prehash::<D>::digest(msg))
    }

    /// Signs an already-computed message digest (e.g. a SHA-256 over a TLS
    /// transcript, an X.509 TBS, or a JWS signing input), deriving the nonce
    /// per RFC 6979.
    ///
    /// The same digest D drives RFC 6979 and hashes the message.
    /// `prehash` is reduced to the curve order's bit length internally, so a
    /// digest wider than the order (e.g. SHA-512 on P-256) is truncated per
    /// SEC1 / FIPS 186-5.
    ///
    /// Nothing random goes into it, and the result is returned as it was computed. A
    /// computation that goes wrong can give a signature that is invalid, and such a one
    /// can put the key at risk. To hold it back, check it with
    /// [`verify_prehash`](EcPublicKey::verify_prehash).
    ///
    /// # Security
    /// The caller owns the guarantee that `prehash` is a cryptographically
    /// strong digest of the intended, protocol-bound message. Signing
    /// attacker-influenced bytes that are not such a digest can enable forgery
    /// at the application layer. Prefer [`sign`](Self::sign) whenever the full
    /// message is available.
    pub fn sign_prehash<D: Digest>(
        &self,
        prehash: &Prehash<D>,
    ) -> Result<EcdsaSignature, RngError> {
        self.sign_digest_bytes::<D>(prehash.0.as_ref())
    }
    fn sign_digest_bytes<D: Digest>(&self, bytes: &[u8]) -> Result<EcdsaSignature, RngError> {
        // No check, unlike for RSA, and no added randomness, unlike for ML-DSA: a decision,
        // which `docs/security.md` states among the trade-offs. Randomness would be a
        // policy that the caller names, never a consequence of there being a source: the
        // same certificate comes out the same each time.
        Ok(EcdsaSignature(
            on_curve!(with SecretOn(&self.0) => SignatureOn, |c, d| ecdsa::sign::<D, _, _>(c, d, bytes)?),
        ))
    }
}

impl EcdsaSignature {
    pub(super) fn from_components(curve: CurveId, r: &[u8], s: &[u8]) -> Result<Self, Error> {
        Ok(Self(on_curve!(make curve => SignatureOn,
            Signature::from_be_bytes(r, s).ok_or(Error::Verification)?)))
    }

    /// Both halves, big-endian and as wide as the order.
    fn halves(&self) -> [SecretBytes; 2] {
        on_curve!(with SignatureOn(&self.0), |sig| [sig.r().to_be_bytes(), sig.s().to_be_bytes()])
    }
}

#[cfg(test)]
impl EcdsaSignature {
    /// The fixed-width big-endian encoding of the first component.
    pub fn r_bytes(&self) -> Vec<u8> {
        self.halves()[0].to_vec()
    }

    /// The fixed-width big-endian encoding of the second component.
    pub fn s_bytes(&self) -> Vec<u8> {
        self.halves()[1].to_vec()
    }

    /// The fixed `r ‖ s` encoding, with each half as wide as the curve order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.r_bytes();
        out.extend_from_slice(&self.s_bytes());
        out
    }
}

impl crate::ZeroizeOnDrop for EcdsaPrivateKey {}

impl crate::ZeroizeOnDrop for EcdhPrivateKey {}

/// DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` - the form used
/// by TLS and X.509.
impl EcdsaSignature {
    /// Encodes the signature as a DER `Ecdsa-Sig-Value`.
    pub fn to_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        encode_sequence(&self.halves().map(|half| encode_integer(&half)).concat())
    }

    /// Decodes a strict DER signature with both components in `[1, n-1]`,
    /// where `n` is the order of the given curve. What is not valid DER is
    /// [`Error::Der`].
    pub fn from_der(der: &[u8], curve: CurveId) -> Result<Self, Error> {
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
    let point = key.public_key().to_sec1();
    if bits == point || bits == compressed(point) {
        Ok(())
    } else {
        Err(Error::PublicKeyMismatch)
    }
}

crate::keys::pkcs8::pkcs8_writers!(EcdsaPrivateKey);

/// SEC1 `ECPrivateKey` DER/PEM (`EC PRIVATE KEY`), the format OpenSSL emits for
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

    /// Encodes the key as a SEC1 PEM document (`-----BEGIN EC PRIVATE KEY-----`).
    pub fn to_sec1_pem(&self) -> SecretPem {
        crate::der::pem_encode_secret(PemLabel::EcPrivateKey, &self.to_sec1_der())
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
    fn parse_sec1(der: &[u8], outer_curve: Option<CurveId>) -> Result<Self, Error> {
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
            let inner =
                CurveId::from_ec_parameters_der(crate::ec::EcParameterFormat::Private, params)?;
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

    /// Parses a SEC1 PEM EC private key.
    pub fn from_sec1_pem(pem: &str) -> Result<Self, Error> {
        let der = crate::der::pem_decode_secret(pem, PemLabel::EcPrivateKey)?;
        Self::from_sec1_der(&der)
    }

    /// Encodes the key as an unencrypted PKCS#8 `PrivateKeyInfo` (RFC 5958):
    /// `id-ecPublicKey` + the curve parameters, wrapping the SEC1
    /// `ECPrivateKey` ([`Self::to_sec1_der`]) in the `privateKey` OCTET STRING.
    pub fn to_pkcs8_der(&self) -> SecretBytes {
        crate::keys::pkcs8::encode(&crate::keys::Codec::ec(self.curve()), &self.to_sec1_der())
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` (see
    /// [`keys::pkcs8`](crate::keys::pkcs8)) wrapping a SEC1
    /// EC private key. The curve is taken from the `privateKeyAlgorithm`
    /// parameters (a named curve, or explicit ones - see
    /// [`CurveId::from_ec_parameters_der`]).
    ///
    /// The inner SEC1 version must be 1, and its private scalar may be of any
    /// width, as in [`from_sec1_der`](Self::from_sec1_der). An optional `[0]`
    /// parameter must name the same curve as the PKCS#8 algorithm parameter,
    /// and a `[1]` publicKey must be the public key of the private scalar. The
    /// outer public key, if present, must also match the scalar. Trailing
    /// data after either structure is rejected. An algorithm other than
    /// `id-ecPublicKey` is [`Error::UnexpectedAlgorithm`].
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        let info = crate::keys::pkcs8::PrivateKeyInfo::parse(der)?;
        Self::from_pkcs8_info(&info)
    }

    pub(crate) fn from_pkcs8_info(
        info: &crate::keys::pkcs8::PrivateKeyInfo<'_>,
    ) -> Result<Self, Error> {
        if crate::keys::Codec::of(info.algorithm().oid()) != Some(crate::keys::Codec::Ec) {
            return Err(Error::UnexpectedAlgorithm);
        }
        // Absent ones are cut off, as those of an RSA key are.
        let parameters = info.algorithm().raw_parameters().unwrap_or_default();
        let curve =
            CurveId::from_ec_parameters_der(crate::ec::EcParameterFormat::Private, parameters)?;
        let key = Self::parse_sec1(info.private_key(), Some(curve))?;
        if let Some(bits) = info.public_key() {
            check_public_point(&key, bits)?;
        }
        Ok(key)
    }

    /// Parses an unencrypted PKCS#8 PEM private key
    /// (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        let der = crate::der::pem_decode_secret(pem, PemLabel::PrivateKey)?;
        Self::from_pkcs8_der(&der)
    }

    /// Parses an `EncryptedPrivateKeyInfo` DER (PBES2) and decrypts it back to a
    /// PKCS#8 EC private key. An envelope that is not opened is
    /// [`Error::Decryption`] with the cause. It is read under
    /// [`Pbes2Limits::DEFAULT`](crate::keys::pbes2::Pbes2Limits::DEFAULT);
    /// for other limits use [`AnyPrivateKey`](crate::keys::AnyPrivateKey).
    pub fn from_pkcs8_der_encrypted(der: &[u8], password: &[u8]) -> Result<Self, Error> {
        use crate::keys::pbes2::{Pbes2Limits, decrypt_private_key};
        decrypt_private_key(der, password, &Pbes2Limits::DEFAULT, |info, _| {
            Self::from_pkcs8_info(info)
        })
        .map_err(Error::Decryption)?
    }

    #[cfg(test)]
    /// PEM-wrapped variant of [`Self::from_pkcs8_der_encrypted`].
    pub fn from_pkcs8_pem_encrypted(pem: &str, password: &[u8]) -> Result<Self, Error> {
        let der = crate::der::pem_decode_secret(pem, PemLabel::EncryptedPrivateKey)?;
        Self::from_pkcs8_der_encrypted(&der, password)
    }
}

/// The same scalar on the same curve, for key agreement.
#[cfg(test)]
impl From<EcdsaPrivateKey> for EcdhPrivateKey {
    fn from(key: EcdsaPrivateKey) -> Self {
        Self(key.0)
    }
}

impl EcdhPrivateKey {
    /// Generates a new ECDH private key on `curve` from `rng`.
    ///
    /// `rng` must implement [`CryptoRng`]. Production callers should pass
    /// `OsRng` or an HMAC-DRBG seeded from one.
    ///
    /// Returns the entropy source's error on failure.
    /// Returns [`RngError::RetryLimitExceeded`] if all allowed draws are rejected.
    pub fn try_generate<R: RngCore + CryptoRng>(
        curve: CurveId,
        rng: &mut R,
    ) -> Result<Self, RngError> {
        draw_secret(curve, rng).map(Self)
    }

    /// The named curve this key lives on.
    pub fn curve(&self) -> CurveId {
        self.0.curve()
    }

    /// The public key `d * G` to send to the peer.
    pub fn public_key(&self) -> EcPublicKey {
        public_key_of(&self.0)
    }

    /// The ECDH shared secret with `peer`: the affine x-coordinate of
    /// `d * peer`, big-endian, `field_len` bytes. A `peer` on another curve is
    /// [`Error::CurveMismatch`], and nothing else fails.
    pub fn diffie_hellman(&self, peer: &EcPublicKey) -> Result<crate::Zeroizing<Vec<u8>>, Error> {
        on_curve!(both SecretOn(&self.0), PointOn(&peer.0),
            |c, d, peer| Ok(ecdsa::ecdh(c, d, peer)),
            else Err(Error::CurveMismatch))
    }
}

#[cfg(test)]
impl EcdhPrivateKey {
    /// Creates an ECDH private key from a big-endian scalar on `curve`.
    pub(crate) fn from_bytes(curve: CurveId, bytes: &[u8]) -> Result<Self, Error> {
        read_secret(curve, bytes).map(Self)
    }

    /// The secret scalar `d`, big-endian, [`CurveId::order_len`] bytes
    /// wide (zero-padded) - the inverse of
    /// [`from_bytes`](Self::from_bytes). See
    /// [`EcdsaPrivateKey::to_bytes`].
    pub(crate) fn to_bytes(&self) -> SecretBytes {
        on_curve!(with SecretOn(&self.0), |d| d.to_be_bytes())
    }
}

#[cfg(test)]
mod tests;
