//! ECDSA and ECDH keys and ECDSA signatures on a curve that is known only once they
//! are read. Each holds a value of `super::values` for its curve, which has had its checks, so
//! the operations here pick the backend and check nothing but that two curves are the same.

use super::Error;
use super::curves::{CurveId, PointOn, SecretOn, SignatureOn, on_curve};
use super::ecdsa;
use super::values::{Affine, Sec1Point, SecretScalar, Signature};
use crate::hash::Digest;
use crate::rng::{CryptoRng, RngError};
use crate::secret::SecretBytes;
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

fn draw_secret<R: CryptoRng>(curve: CurveId, rng: &mut R) -> Result<SecretOn, RngError> {
    Ok(on_curve!(make curve => SecretOn, SecretScalar::try_generate(rng)?))
}

fn public_key_of(secret: &SecretOn) -> EcPublicKey {
    EcPublicKey(on_curve!(with SecretOn(secret) => PointOn, |c, d| d.public_point(c)))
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
        Self::decode(curve, Sec1Point::split(bytes, curve.field_len())?)
    }

    /// Reads an uncompressed SEC 1 point. Checks length before form, then coordinates.
    pub fn from_uncompressed_sec1(curve: CurveId, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != curve.uncompressed_point_len() {
            return Err(Error::PointLength);
        }
        // At this length a compressed tag is also a form error.
        match Sec1Point::split(bytes, curve.field_len()) {
            Ok(point @ Sec1Point::Uncompressed { .. }) => Self::decode(curve, point),
            _ => Err(Error::PointTag),
        }
    }

    fn decode(curve: CurveId, point: Sec1Point<'_>) -> Result<Self, Error> {
        Ok(Self(
            on_curve!(make curve => PointOn, Affine::from_sec1(point)?),
        ))
    }

    /// Encodes the key as an uncompressed SEC1 point (`0x04 || X || Y`).
    pub fn to_sec1(&self) -> Vec<u8> {
        on_curve!(with PointOn(&self.0), |point| point.to_sec1())
    }

    pub(crate) fn compressed_sec1(&self) -> Vec<u8> {
        on_curve!(with PointOn(&self.0), |point| point.compressed_sec1())
    }

    /// The named curve this key belongs to.
    pub fn curve(&self) -> CurveId {
        self.0.curve()
    }

    /// Verifies `sig` over `msg`, hashing with `D`.
    pub fn verify<D: Digest>(
        &self,
        msg: &[u8],
        sig: &EcdsaSignature,
    ) -> Result<(), super::VerificationFailed> {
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
    ) -> Result<(), super::VerificationFailed> {
        self.verify_digest_bytes(prehash.0.as_ref(), sig)
    }
    fn verify_digest_bytes(
        &self,
        bytes: &[u8],
        sig: &EcdsaSignature,
    ) -> Result<(), super::VerificationFailed> {
        on_curve!(both PointOn(&self.0), SignatureOn(&sig.0),
            |c, key, sig| ecdsa::verify(c, key, bytes, sig),
            else Err(super::VerificationFailed))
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
    pub fn try_generate<R: CryptoRng>(curve: CurveId, rng: &mut R) -> Result<Self, RngError> {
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
    pub(super) fn from_components(
        curve: CurveId,
        r: &[u8],
        s: &[u8],
    ) -> Result<Self, super::SignatureError> {
        Ok(Self(on_curve!(make curve => SignatureOn,
            Signature::from_be_bytes(r, s).ok_or(super::SignatureError::ComponentRange)?)))
    }

    /// Both halves, big-endian and as wide as the order.
    fn halves(&self) -> [Vec<u8>; 2] {
        on_curve!(with SignatureOn(&self.0), |sig| sig.halves())
    }
}

#[cfg(test)]
impl EcdsaSignature {
    /// The fixed-width big-endian encoding of the first component.
    pub fn r_bytes(&self) -> Vec<u8> {
        let [r, _] = self.halves();
        r
    }

    /// The fixed-width big-endian encoding of the second component.
    pub fn s_bytes(&self) -> Vec<u8> {
        let [_, s] = self.halves();
        s
    }

    /// The fixed `r ‖ s` encoding, with each half as wide as the curve order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let [mut out, s] = self.halves();
        out.extend_from_slice(&s);
        out
    }
}

impl straumr_base::wipe::ZeroizeOnDrop for EcdsaPrivateKey {}

impl straumr_base::wipe::ZeroizeOnDrop for EcdhPrivateKey {}

mod sec1;
mod signature;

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
    pub fn try_generate<R: CryptoRng>(curve: CurveId, rng: &mut R) -> Result<Self, RngError> {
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
    /// [`super::CurveMismatch`], and nothing else fails.
    pub fn diffie_hellman(
        &self,
        peer: &EcPublicKey,
    ) -> Result<straumr_base::wipe::Zeroizing<Vec<u8>>, super::CurveMismatch> {
        let mut out = straumr_base::wipe::Zeroizing::new(alloc::vec![0; self.curve().field_len()]);
        on_curve!(both SecretOn(&self.0), PointOn(&peer.0),
            |c, d, peer| d.ecdh(c, peer, &mut out),
            else return Err(super::CurveMismatch));
        Ok(out)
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
