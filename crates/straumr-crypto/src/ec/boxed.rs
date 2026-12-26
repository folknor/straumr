//! Runtime multi-curve ECDSA and ECDH ([`BoxedUint`] keys and signatures;
//! arithmetic runs on the stack through the selected curve backend).
//!
//! For keys whose curve is known only once they are parsed.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::Error;
use super::curves::{CurveId, with_curve};
use super::ecdsa::{self, CurveArith};
use crate::algorithm_oid;
use crate::bignum::BoxedUint;
use crate::ct::ConstantTimeLess;
use crate::hash::Digest;
use crate::rng::{CryptoRng, RngCore, RngError};
use crate::zeroize::Zeroizing;
use alloc::vec;
use alloc::vec::Vec;

/// A validated affine point for ECDSA verification or ECDH.
#[derive(Clone, Debug)]
pub struct BoxedEcPublicKey {
    curve: CurveId,
    x: BoxedUint,
    y: BoxedUint,
}

/// A runtime-curve ECDSA private key (a scalar in `[1, n-1]`).
#[derive(Clone)]
pub struct BoxedEcdsaPrivateKey {
    curve: CurveId,
    d: BoxedUint,
}

/// A runtime-curve ECDSA signature `(r, s)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxedEcdsaSignature {
    curve: CurveId,
    r: BoxedUint,
    s: BoxedUint,
}

/// A runtime-curve ECDH private key.
#[derive(Clone)]
pub struct BoxedEcdhPrivateKey {
    curve: CurveId,
    d: BoxedUint,
}

/// `1 <= v < n`, evaluated without short-circuiting (`v` may be a secret
/// scalar - private-key import, nonce rejection sampling - so the zero test
/// and the comparison must not leak which limb first differed).
fn in_range(v: &BoxedUint, n: &BoxedUint) -> bool {
    // Public in every caller: a key-import verdict the caller sees as
    // `Ok`/`Err`, or an RFC 6979 / rejection-sampling decision whose only
    // observable is the (public) retry count.
    super::scalar_in_range(v.ct_is_zero(), v.ct_lt(n))
}

fn derive_public_key(curve: CurveId, d: &BoxedUint) -> BoxedEcPublicKey {
    let (x, y) = with_curve!(curve, |c| ecdsa::public_key(c, d));
    BoxedEcPublicKey { curve, x, y }
}

/// The `AlgorithmIdentifier` of a key on `curve`, public or private.
fn key_algorithm(curve: CurveId) -> Vec<u8> {
    crate::der::algorithm_identifier_with(
        algorithm_oid::EC_PUBLIC_KEY,
        &curve.to_ec_parameters_der(),
    )
}

/// The compressed form of an uncompressed SEC1 point.
fn compressed(mut point: Vec<u8>) -> Vec<u8> {
    let width = point.len() / 2;
    point[0] = 2 | (point[2 * width] & 1);
    point.truncate(1 + width);
    point
}

impl BoxedEcPublicKey {
    /// Parses a SEC1 point on `curve`, accepting both the uncompressed form
    /// (`0x04 || X || Y`, `1 + 2·field_len` bytes) and the **compressed** form
    /// (`0x02`/`0x03 || X`, `1 + field_len` bytes), where the tag's low bit is
    /// the parity of `Y`. Compressed decoding recovers `Y` via the field square
    /// root. Both forms require the tag byte.
    ///
    /// Rejects a bad length/tag, an out-of-range coordinate, an off-curve point,
    /// or an abscissa with no square root. All supported curves have cofactor one.
    pub fn from_sec1(curve: CurveId, bytes: &[u8]) -> Result<Self, Error> {
        let (x, y) = with_curve!(curve, |c| ecdsa::decode(c, bytes))?;
        Ok(BoxedEcPublicKey { curve, x, y })
    }

    /// Encodes the key as an uncompressed SEC1 point (`0x04 || X || Y`).
    pub fn to_sec1(&self) -> Vec<u8> {
        let flen = self.curve.field_len();
        let mut out = vec![0u8; 1 + 2 * flen];
        out[0] = 0x04;
        out[1..1 + flen].copy_from_slice(&self.x.to_be_bytes(flen));
        out[1 + flen..].copy_from_slice(&self.y.to_be_bytes(flen));
        out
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
        encode_sequence(&[key_algorithm(self.curve), encode_bit_string(point)].concat())
    }

    /// The named curve this key belongs to.
    pub fn curve(&self) -> CurveId {
        self.curve
    }

    /// Verifies `sig` over `msg`, hashing with `D`.
    pub fn verify<D: Digest>(&self, msg: &[u8], sig: &BoxedEcdsaSignature) -> Result<(), Error> {
        self.verify_prehash(D::digest(msg).as_ref(), sig)
    }

    /// Verifies `sig` over an already-computed message digest `prehash`. Unlike
    /// signing, verification takes no hash type parameter - it only reduces
    /// `prehash` to the curve order's bit length. See
    /// [`BoxedEcdsaPrivateKey::sign_prehash`].
    pub fn verify_prehash(&self, prehash: &[u8], sig: &BoxedEcdsaSignature) -> Result<(), Error> {
        with_curve!(self.curve, |c| self.verify_with(c, prehash, sig))
    }

    fn verify_with<const L: usize, C: CurveArith<L>>(
        &self,
        c: &C,
        prehash: &[u8],
        sig: &BoxedEcdsaSignature,
    ) -> Result<(), Error> {
        if self.curve != sig.curve {
            return Err(Error::Verification);
        }
        ecdsa::verify(c, &self.x, &self.y, prehash, &sig.r, &sig.s)
    }
}

impl BoxedEcdsaPrivateKey {
    /// Creates a private key from a big-endian scalar on `curve`, checking it is
    /// in `[1, n-1]`.
    pub fn from_bytes(curve: CurveId, bytes: &[u8]) -> Result<Self, Error> {
        let d = BoxedUint::from_be_bytes(bytes);
        let n = with_curve!(curve, |c| c.order());
        if in_range(&d, &n) {
            Ok(BoxedEcdsaPrivateKey { curve, d })
        } else {
            Err(Error::InvalidKey)
        }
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
        let n = with_curve!(curve, |c| c.order());
        let d = crate::bignum::prime::uniform_below(1, &n, rng)?;
        Ok(Self { curve, d })
    }

    /// The secret scalar `d` as a big-endian byte string of the curve's
    /// order width ([`CurveId::order_len`] bytes, e.g. 32 for P-256, 66
    /// for P-521), left-padded with zeros - the `privateKey` octets of a
    /// SEC1 `ECPrivateKey` and the input [`from_bytes`](Self::from_bytes)
    /// takes back. Returned in a [`Zeroizing`] buffer that wipes itself on
    /// drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.d.to_be_bytes(self.curve.order_len()))
    }

    /// The named curve this key belongs to.
    pub fn curve(&self) -> CurveId {
        self.curve
    }

    /// Derives the public key `d * G`.
    pub fn public_key(&self) -> BoxedEcPublicKey {
        derive_public_key(self.curve, &self.d)
    }

    /// Sign with the digest selected by this curve.
    pub fn sign_natural(&self, msg: &[u8]) -> Result<BoxedEcdsaSignature, Error> {
        crate::with_digest!(self.curve.natural_hash(), D => self.sign::<D>(msg))
    }

    /// Signs `msg`, hashing with `D` and deriving the nonce per RFC 6979.
    pub fn sign<D: Digest>(&self, msg: &[u8]) -> Result<BoxedEcdsaSignature, Error> {
        self.sign_prehash::<D>(D::digest(msg).as_ref())
    }

    /// Signs an already-computed message digest (e.g. a SHA-256 over a TLS
    /// transcript, an X.509 TBS, or a JWS signing input), deriving the nonce
    /// per RFC 6979.
    ///
    /// `D` is the hash used for the RFC 6979 nonce derivation - pass the same
    /// hash that produced `prehash` so the deterministic nonce (and thus the
    /// signature) matches [`sign::<D>`](Self::sign) and the RFC 6979 vectors.
    /// `prehash` is reduced to the curve order's bit length internally, so a
    /// digest wider than the order (e.g. SHA-512 on P-256) is truncated per
    /// SEC1 / FIPS 186-5.
    ///
    /// # Security
    /// The caller owns the guarantee that `prehash` is a cryptographically
    /// strong digest of the intended, protocol-bound message. Signing
    /// attacker-influenced bytes that are not such a digest can enable forgery
    /// at the application layer. Prefer [`sign`](Self::sign) whenever the full
    /// message is available.
    pub fn sign_prehash<D: Digest>(&self, prehash: &[u8]) -> Result<BoxedEcdsaSignature, Error> {
        let (r, s) = with_curve!(self.curve, |c| ecdsa::sign::<D, _, _>(c, &self.d, prehash))?;
        Ok(BoxedEcdsaSignature {
            curve: self.curve,
            r,
            s,
        })
    }
}

impl BoxedEcdsaSignature {
    pub(super) fn from_components(
        curve: CurveId,
        r: BoxedUint,
        s: BoxedUint,
    ) -> Result<Self, Error> {
        let n = with_curve!(curve, |c| c.order());
        if !in_range(&r, &n) || !in_range(&s, &n) {
            return Err(Error::Verification);
        }
        Ok(Self { curve, r, s })
    }
}

#[cfg(test)]
impl BoxedEcdsaSignature {
    /// The `r` component as a `BoxedUint`. Use [`Self::r_bytes`] for the
    /// fixed-width big-endian byte encoding.
    pub fn r(&self) -> &BoxedUint {
        &self.r
    }

    /// The `s` component as a `BoxedUint`. See [`Self::r`].
    pub fn s(&self) -> &BoxedUint {
        &self.s
    }

    /// The fixed-width big-endian encoding of the first component.
    pub fn r_bytes(&self) -> Vec<u8> {
        self.r.to_be_bytes(self.curve.order_len())
    }

    /// The fixed-width big-endian encoding of the second component.
    pub fn s_bytes(&self) -> Vec<u8> {
        self.s.to_be_bytes(self.curve.order_len())
    }

    /// The fixed `r ‖ s` encoding, with each half as wide as the curve order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.r_bytes();
        out.extend_from_slice(&self.s_bytes());
        out
    }
}

impl Drop for BoxedEcdsaPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the scalar `d` before its heap-backing `Vec`
        // is freed. Mirrors the manual-wipe convention used elsewhere in
        // the crate (e.g. `cipher/poly1305.rs`, `cipher/aes/mod.rs`).
        self.d.zeroize();
    }
}

impl Drop for BoxedEcdhPrivateKey {
    fn drop(&mut self) {
        // Best-effort wipe of the ECDH scalar `d`. See `BoxedEcdsaPrivateKey`.
        self.d.zeroize();
    }
}

/// DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` - the form used
/// by TLS and X.509.
impl BoxedEcdsaSignature {
    /// Encodes the signature as a DER `Ecdsa-Sig-Value`.
    pub fn to_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        let len = self.curve.order_len();
        encode_sequence(
            &[
                encode_integer(&self.r.to_be_bytes(len)),
                encode_integer(&self.s.to_be_bytes(len)),
            ]
            .concat(),
        )
    }

    /// Decodes a strict DER signature with both components in `[1, n-1]`,
    /// where `n` is the order of the given curve. What is not valid DER is
    /// [`Error::Malformed`].
    #[expect(
        clippy::map_err_ignore,
        reason = "the tests of straumr-tls know a signature that is no DER by `Malformed`, which has no cause"
    )]
    pub fn from_der(der: &[u8], curve: CurveId) -> Result<Self, Error> {
        let max_len = curve.order_len();
        use crate::der::Reader;
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence().map_err(|_| Error::Malformed)?;
        let r = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        let s = seq
            .read_unsigned_integer_bytes()
            .map_err(|_| Error::Malformed)?;
        seq.finish().map_err(|_| Error::Malformed)?;
        reader.finish().map_err(|_| Error::Malformed)?;
        // Bound allocation using the DER magnitude before decoding either integer.
        let (r, _) = crate::der::unsigned_magnitude(r);
        let (s, _) = crate::der::unsigned_magnitude(s);
        if r.len() > max_len || s.len() > max_len {
            return Err(Error::Verification);
        }
        Self::from_components(
            curve,
            BoxedUint::from_be_bytes(r),
            BoxedUint::from_be_bytes(s),
        )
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
    key: &BoxedEcdsaPrivateKey,
) -> Result<(), Error> {
    use crate::der::{Reader, tag};
    if seq.peek_tag() != Some(tag::context(1)) {
        // Absent: the field is OPTIONAL, so this is a perfectly good key.
        return Ok(());
    }
    let field = seq.read_tlv(tag::context(1))?;
    let mut pr = Reader::new(field);
    let bits = pr.read_bit_string()?;
    pr.finish()?;
    check_public_point(key, bits)
}

fn check_public_point(key: &BoxedEcdsaPrivateKey, bits: &[u8]) -> Result<(), Error> {
    // A point has these two encodings and no other, so whatever else is there is not
    // the public key of this scalar, be it a point or not.
    let point = key.public_key().to_sec1();
    if bits == point || bits == compressed(point) {
        Ok(())
    } else {
        Err(Error::InvalidKey)
    }
}

/// SEC1 `ECPrivateKey` DER/PEM (`EC PRIVATE KEY`), the format OpenSSL emits for
/// EC keys.
impl BoxedEcdsaPrivateKey {
    /// Encodes a SEC1 `ECPrivateKey` with the named-curve OID and public key.
    pub fn to_sec1_der(&self) -> Vec<u8> {
        use crate::der::{
            encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_sequence,
        };
        // Every buffer that holds `d` is wiped on drop, and `body` is sized
        // up front so no growth leaves an unwiped copy behind.
        let d = Zeroizing::new(self.d.to_be_bytes(self.curve.order_len()));
        let priv_oct = Zeroizing::new(encode_octet_string(&d));
        let version = encode_integer(&[1]);
        // parameters [0] EXPLICIT ECParameters.
        let params = encode_context(0, &self.curve.to_ec_parameters_der());
        // publicKey [1] EXPLICIT BIT STRING (uncompressed SEC1 point).
        let pubkey = encode_context(1, &encode_bit_string(&self.public_key().to_sec1()));
        let mut body = Zeroizing::new(Vec::with_capacity(
            version.len() + priv_oct.len() + params.len() + pubkey.len(),
        ));
        for part in [&version[..], &priv_oct[..], &params[..], &pubkey[..]] {
            body.extend_from_slice(part);
        }
        encode_sequence(&body)
    }

    /// Encodes the key as a SEC1 PEM document (`-----BEGIN EC PRIVATE KEY-----`).
    pub fn to_sec1_pem(&self) -> alloc::string::String {
        let der = Zeroizing::new(self.to_sec1_der());
        crate::der::pem_encode("EC PRIVATE KEY", &der)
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
        if seq.read_integer_bytes()? != [1] {
            return Err(Error::Malformed);
        }
        let priv_bytes = seq.read_octet_string()?;
        let curve = if seq.peek_tag() == Some(tag::context(0)) {
            let params = seq.read_tlv(tag::context(0))?;
            let inner = CurveId::from_ec_parameters_der(params)?;
            if outer_curve.is_some_and(|outer| outer != inner) {
                return Err(Error::Malformed);
            }
            inner
        } else {
            outer_curve.ok_or(Error::Malformed)?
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
        let der = Zeroizing::new(crate::der::pem_decode(pem, "EC PRIVATE KEY")?);
        Self::from_sec1_der(&der)
    }

    /// Encodes the key as an unencrypted PKCS#8 `PrivateKeyInfo` (RFC 5958):
    /// `id-ecPublicKey` + the curve parameters, wrapping the SEC1
    /// `ECPrivateKey` ([`Self::to_sec1_der`]) in the `privateKey` OCTET STRING.
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence};
        let algid = key_algorithm(self.curve);
        // The SEC1 encoding and its OCTET STRING wrapping hold `d`: wipe
        // both on drop, and size `body` up front so no growth leaves a copy.
        let sec1 = Zeroizing::new(self.to_sec1_der());
        let inner = Zeroizing::new(encode_octet_string(&sec1));
        let version = encode_integer(&[0]);
        let mut body = Zeroizing::new(Vec::with_capacity(
            version.len() + algid.len() + inner.len(),
        ));
        for part in [&version[..], &algid[..], &inner[..]] {
            body.extend_from_slice(part);
        }
        encode_sequence(&body)
    }

    /// Encodes the key as an unencrypted PKCS#8 PEM document
    /// (`-----BEGIN PRIVATE KEY-----`).
    pub fn to_pkcs8_pem(&self) -> alloc::string::String {
        let der = Zeroizing::new(self.to_pkcs8_der());
        crate::der::pem_encode("PRIVATE KEY", &der)
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` (see
    /// [`der::pkcs8`](crate::der::pkcs8)) wrapping a SEC1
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
        let info = crate::der::pkcs8::PrivateKeyInfo::parse(der)?;
        Self::from_pkcs8_info(&info)
    }

    pub(crate) fn from_pkcs8_info(
        info: &crate::der::pkcs8::PrivateKeyInfo<'_>,
    ) -> Result<Self, Error> {
        if info.algorithm.oid() != algorithm_oid::EC_PUBLIC_KEY {
            return Err(Error::UnexpectedAlgorithm);
        }
        // Absent ones are cut off, as those of an RSA key are.
        let parameters = info.algorithm.raw_parameters().unwrap_or_default();
        let curve = CurveId::from_ec_parameters_der(parameters)?;
        let key = Self::parse_sec1(info.private_key, Some(curve))?;
        if let Some(bits) = info.public_key {
            check_public_point(&key, bits)?;
        }
        Ok(key)
    }

    /// Parses an unencrypted PKCS#8 PEM private key
    /// (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        let der = Zeroizing::new(crate::der::pem_decode(pem, "PRIVATE KEY")?);
        Self::from_pkcs8_der(&der)
    }

    /// Encrypts the PKCS#8 encoding under PBES2 (RFC 5958 §3 + RFC 8018 §6.2)
    /// with caller-supplied parameters, returning the DER `EncryptedPrivateKeyInfo`.
    /// Errors as [`crate::der::pkcs8::pbes2::encrypt`].
    pub fn to_pkcs8_der_encrypted(
        &self,
        password: &[u8],
        params: &crate::der::pkcs8::pbes2::Pbes2Params,
        rng: &mut (impl crate::rng::RngCore + crate::rng::CryptoRng),
    ) -> Result<Vec<u8>, crate::der::pkcs8::pbes2::Error> {
        let der = Zeroizing::new(self.to_pkcs8_der());
        crate::der::pkcs8::pbes2::encrypt(&der, password, params, rng)
    }

    /// PEM-wrapped variant of [`Self::to_pkcs8_der_encrypted`]
    /// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`).
    pub fn to_pkcs8_pem_encrypted(
        &self,
        password: &[u8],
        params: &crate::der::pkcs8::pbes2::Pbes2Params,
        rng: &mut (impl crate::rng::RngCore + crate::rng::CryptoRng),
    ) -> Result<alloc::string::String, crate::der::pkcs8::pbes2::Error> {
        let der = Zeroizing::new(self.to_pkcs8_der());
        crate::der::pkcs8::pbes2::encrypt_pem(&der, password, params, rng)
    }

    /// Parses an `EncryptedPrivateKeyInfo` DER (PBES2) and decrypts it back to a
    /// PKCS#8 EC private key. An envelope that is not opened is
    /// [`Error::Decryption`] with the cause. It is read under
    /// [`Pbes2Limits::DEFAULT`](crate::der::pkcs8::pbes2::Pbes2Limits::DEFAULT);
    /// for other limits use [`AnyPrivateKey`](crate::keys::AnyPrivateKey).
    pub fn from_pkcs8_der_encrypted(der: &[u8], password: &[u8]) -> Result<Self, Error> {
        use crate::der::pkcs8::pbes2::{Pbes2Limits, decrypt_private_key};
        let inner =
            decrypt_private_key(der, password, &Pbes2Limits::DEFAULT).map_err(Error::Decryption)?;
        Self::from_pkcs8_der(&inner)
    }

    #[cfg(test)]
    /// PEM-wrapped variant of [`Self::from_pkcs8_der_encrypted`].
    pub fn from_pkcs8_pem_encrypted(pem: &str, password: &[u8]) -> Result<Self, Error> {
        let der = crate::der::pem_decode(pem, "ENCRYPTED PRIVATE KEY")?;
        Self::from_pkcs8_der_encrypted(&der, password)
    }
}

/// The same scalar on the same curve, for key agreement. The ECDSA key is
/// dropped (and wiped) after its scalar is copied.
#[cfg(test)]
impl From<BoxedEcdsaPrivateKey> for BoxedEcdhPrivateKey {
    fn from(key: BoxedEcdsaPrivateKey) -> Self {
        BoxedEcdhPrivateKey {
            curve: key.curve,
            d: key.d.clone(),
        }
    }
}

impl BoxedEcdhPrivateKey {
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
        let n = with_curve!(curve, |c| c.order());
        let d = crate::bignum::prime::uniform_below(1, &n, rng)?;
        Ok(Self { curve, d })
    }

    /// The named curve this key lives on.
    pub fn curve(&self) -> CurveId {
        self.curve
    }

    /// The public key `d * G` to send to the peer.
    pub fn public_key(&self) -> BoxedEcPublicKey {
        derive_public_key(self.curve, &self.d)
    }

    /// The ECDH shared secret with `peer`: the affine x-coordinate of
    /// `d * peer`, big-endian, `field_len` bytes. A `peer` on another curve is
    /// [`Error::CurveMismatch`], and nothing else fails.
    pub fn diffie_hellman(
        &self,
        peer: &BoxedEcPublicKey,
    ) -> Result<crate::Zeroizing<Vec<u8>>, Error> {
        if peer.curve != self.curve {
            return Err(Error::CurveMismatch);
        }
        Ok(with_curve!(self.curve, |c| ecdsa::ecdh(
            c, &self.d, &peer.x, &peer.y
        )))
    }
}

#[cfg(test)]
impl BoxedEcdhPrivateKey {
    /// Creates an ECDH private key from a big-endian scalar on `curve`.
    pub(crate) fn from_bytes(curve: CurveId, bytes: &[u8]) -> Result<Self, Error> {
        let d = BoxedUint::from_be_bytes(bytes);
        let n = with_curve!(curve, |c| c.order());
        if in_range(&d, &n) {
            Ok(BoxedEcdhPrivateKey { curve, d })
        } else {
            Err(Error::InvalidKey)
        }
    }

    /// The secret scalar `d`, big-endian, [`CurveId::order_len`] bytes
    /// wide (zero-padded), in a [`Zeroizing`] buffer - the inverse of
    /// [`from_bytes`](Self::from_bytes). See
    /// [`BoxedEcdsaPrivateKey::to_bytes`].
    pub(crate) fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.d.to_be_bytes(self.curve.order_len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::curves::P256_ENGINE;
    use crate::hash::{Sha256, Sha384, Sha512};

    fn from_hex(s: &str) -> Vec<u8> {
        straumr_test_support::from_hex_vec(s)
    }

    #[test]
    fn key_generation_rejects_a_stuck_rng_at_draw_limit() {
        #[derive(Default)]
        struct StuckRng(usize);

        impl RngCore for StuckRng {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                self.0 += 1;
                assert!(self.0 <= crate::bignum::prime::DRAW_LIMIT);
                dest.fill(0);
                Ok(())
            }
        }

        impl CryptoRng for StuckRng {}

        let mut rng = StuckRng::default();
        assert_eq!(
            BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).err(),
            Some(RngError::RetryLimitExceeded)
        );
        assert_eq!(rng.0, crate::bignum::prime::DRAW_LIMIT);

        let mut rng = StuckRng::default();
        assert_eq!(
            BoxedEcdhPrivateKey::try_generate(CurveId::P521, &mut rng).err(),
            Some(RngError::RetryLimitExceeded)
        );
        assert_eq!(rng.0, crate::bignum::prime::DRAW_LIMIT);
    }

    // RFC 6979 A.2.5 - P-256, SHA-256, message "sample".
    #[test]
    fn rfc6979_p256_sample() {
        let d = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        let sig = sk.sign::<Sha256>(b"sample").unwrap();
        assert_eq!(
            sig.r.to_be_bytes(32),
            from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
        assert_eq!(
            sig.s.to_be_bytes(32),
            from_hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
        );
        sk.public_key().verify::<Sha256>(b"sample", &sig).unwrap();
    }

    // Prehash signing matches the message-hashing path (and thus the RFC 6979
    // vector): sign_prehash::<D>(D::digest(m)) == sign::<D>(m), and the result
    // verifies both ways. Covers P-256/384/521 and a SHA-512 prehash on P-256
    // (digest wider than the order, truncated per FIPS 186-5).
    #[test]
    fn sign_prehash_matches_message_signing() {
        use crate::hash::Digest;
        let mut rng = crate::test_util::drbg(b"prehash-ec", b"n");
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let sk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let msg = b"prehash equivalence";
            let from_msg = sk.sign::<Sha256>(msg).unwrap();
            let from_hash = sk
                .sign_prehash::<Sha256>(Sha256::digest(msg).as_ref())
                .unwrap();
            assert_eq!(from_msg.r_bytes(), from_hash.r_bytes());
            assert_eq!(from_msg.s_bytes(), from_hash.s_bytes());
            // verify_prehash accepts a signature made over the message, and the
            // message-hashing verify accepts a signature made over the prehash.
            let pk = sk.public_key();
            pk.verify_prehash(Sha256::digest(msg).as_ref(), &from_msg)
                .unwrap();
            pk.verify::<Sha256>(msg, &from_hash).unwrap();
            // A different prehash must not verify.
            assert!(
                pk.verify_prehash(Sha256::digest(b"other").as_ref(), &from_msg)
                    .is_err()
            );
        }
        // RFC 6979 A.2.5 exact vector via the prehash entry point.
        let d = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        let sig = sk
            .sign_prehash::<Sha256>(Sha256::digest(b"sample").as_ref())
            .unwrap();
        assert_eq!(
            sig.r.to_be_bytes(32),
            from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
    }

    // RFC 6979 A.2.6 - P-384, SHA-384, message "sample".
    #[test]
    fn rfc6979_p384_sample() {
        let d = from_hex(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8\
             96d5724e4c70a825f872c9ea60d2edf5",
        );
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P384, &d).unwrap();
        assert_eq!(
            sk.public_key().to_sec1(),
            from_hex(
                "04\
                 ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64\
                 def8f0ea9055866064a254515480bc13\
                 8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1\
                 288b231c3ae0d4fe7344fd2533264720"
            )
        );
        let sig = sk.sign::<Sha384>(b"sample").unwrap();
        assert_eq!(
            sig.r.to_be_bytes(48),
            from_hex(
                "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
                 81a648152e44acf96e36dd1e80fabe46"
            )
        );
        assert_eq!(
            sig.s.to_be_bytes(48),
            from_hex(
                "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
                 a329c145786e679e7b82c71a38628ac8"
            )
        );
        sk.public_key().verify::<Sha384>(b"sample", &sig).unwrap();
    }

    // RFC 6979 A.2.7 - P-521, SHA-512, message "sample".
    #[test]
    fn rfc6979_p521_sample() {
        let d = from_hex(
            "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75\
             caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b8\
             3538",
        );
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P521, &d).unwrap();
        let sig = sk.sign::<Sha512>(b"sample").unwrap();
        assert_eq!(
            sig.r.to_be_bytes(66),
            from_hex(
                "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f\
                 174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e3\
                 77fa"
            )
        );
        sk.public_key().verify::<Sha512>(b"sample", &sig).unwrap();
    }

    #[test]
    fn ec_private_key_sec1_roundtrip() {
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let mut rng = crate::test_util::drbg(b"sec1", b"n");
            let sk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();

            let pem = sk.to_sec1_pem();
            assert!(pem.starts_with("-----BEGIN EC PRIVATE KEY-----"));
            let parsed = BoxedEcdsaPrivateKey::from_sec1_pem(&pem).unwrap();
            assert_eq!(parsed.curve(), curve);
            // Same key: public points match.
            assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
        }
    }

    // Compressed (0x02/0x03 || X) SEC1 parsing recovers the same point as the
    // uncompressed form, across every supported curve - i.e. a correct lift_x.
    #[test]
    fn from_sec1_compressed_roundtrip() {
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let mut rng = crate::test_util::drbg(b"compressed", b"n");
            let flen = curve.field_len();
            for _ in 0..4 {
                let pk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng)
                    .unwrap()
                    .public_key();
                let uncompressed = pk.to_sec1(); // 0x04 || X || Y
                let x = &uncompressed[1..1 + flen];
                let y_odd = uncompressed[1 + 2 * flen - 1] & 1;
                let mut compressed = alloc::vec![0x02 | y_odd];
                compressed.extend_from_slice(x);
                let parsed = BoxedEcPublicKey::from_sec1(curve, &compressed).unwrap();
                assert_eq!(parsed.to_sec1(), uncompressed);
            }
        }
        // A bad tag / length is rejected.
        assert!(BoxedEcPublicKey::from_sec1(CurveId::P256, &[0x05; 33]).is_err());
        assert!(BoxedEcPublicKey::from_sec1(CurveId::P256, &[0x02; 10]).is_err());
    }

    #[test]
    fn ec_pkcs8_roundtrip() {
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let mut rng = crate::test_util::drbg(b"pkcs8", b"n");
            let sk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            // Unencrypted PKCS#8 PEM round-trip.
            let pem = sk.to_pkcs8_pem();
            assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
            let parsed = BoxedEcdsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
            assert_eq!(parsed.curve(), curve);
            assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
            // DER round-trip too.
            let parsed_der = BoxedEcdsaPrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
            assert_eq!(parsed_der.public_key().to_sec1(), sk.public_key().to_sec1());
        }
    }

    /// The value of the scalar decides, not the number of octets it was
    /// written in: leading zeros may be missing or in excess, as in the key
    /// files of old OpenSSL. The range check, the public key check and our
    /// own encoding are unaffected.
    #[test]
    fn ec_private_key_of_any_width_is_read_in_both_containers() {
        use crate::der::{
            encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_sequence,
        };
        for &curve in CurveId::ALL {
            let params = curve.to_ec_parameters_der();
            let alg = key_algorithm(curve);
            let width = curve.order_len();
            let public = |scalar: u8| {
                BoxedEcdsaPrivateKey::from_bytes(curve, &[scalar])
                    .unwrap()
                    .public_key()
                    .to_sec1()
            };
            // The same scalar octets and public key as SEC1 and as PKCS#8.
            let parse = |d: &[u8], point: &[u8]| {
                let head = [encode_integer(&[1]), encode_octet_string(d)].concat();
                let point = encode_context(1, &encode_bit_string(point));
                let sec1 = encode_sequence(
                    &[&head[..], &encode_context(0, &params)[..], &point[..]].concat(),
                );
                let inner = encode_octet_string(&encode_sequence(&[head, point].concat()));
                let pkcs8 = encode_sequence(&[encode_integer(&[0]), alg.clone(), inner].concat());
                [
                    BoxedEcdsaPrivateKey::from_sec1_der(&sec1),
                    BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8),
                ]
            };
            let mut full = vec![0; width];
            full[width - 1] = 3;
            let expected = BoxedEcdsaPrivateKey::from_bytes(curve, &full).unwrap();
            for len in [1, width - 1, width, width + 1, width + 40] {
                let mut d = vec![0; len];
                d[len - 1] = 3;
                for parsed in parse(&d, &public(3)) {
                    let key = parsed.unwrap();
                    assert_eq!(*key.to_bytes(), full, "{curve:?} {len}");
                    assert_eq!(key.to_sec1_der(), expected.to_sec1_der());
                }
                for parsed in parse(&d, &public(5)) {
                    assert_eq!(parsed.err(), Some(Error::InvalidKey), "{curve:?} {len}");
                }
            }
            // Zero, the order, and a value just above the order's width.
            let n = with_curve!(curve, |c| c.order());
            let mut above = vec![0; width + 1];
            above[0] = 1;
            for d in [
                vec![],
                vec![0; width],
                n.to_be_bytes(width),
                n.to_be_bytes(width + 1),
                above,
            ] {
                for parsed in parse(&d, &public(3)) {
                    assert_eq!(parsed.err(), Some(Error::InvalidKey), "{curve:?} {d:x?}");
                }
            }
        }
    }

    /// A SEC1 / PKCS#8 EC key must agree with itself: an embedded `[1]`
    /// publicKey belonging to a different scalar, an inner `[0]` naming a
    /// different curve, and trailing data are all rejected - while keys
    /// without the optional fields still load.
    #[test]
    fn ec_private_key_optional_fields_are_validated() {
        use crate::der::{
            encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_oid,
            encode_sequence,
        };
        let mut rng = crate::test_util::drbg(b"pkcs8-strict", b"n");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let other = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();

        // Builds a SEC1 ECPrivateKey with the given optional fields.
        let sec1 = |params: Option<CurveId>, pubkey: Option<&BoxedEcdsaPrivateKey>| {
            let mut body = encode_integer(&[1]);
            body.extend_from_slice(&encode_octet_string(
                &sk.d.to_be_bytes(CurveId::P256.order_len()),
            ));
            if let Some(c) = params {
                body.extend_from_slice(&encode_context(0, &encode_oid(c.named_curve_oid())));
            }
            if let Some(k) = pubkey {
                body.extend_from_slice(&encode_context(
                    1,
                    &encode_bit_string(&k.public_key().to_sec1()),
                ));
            }
            encode_sequence(&body)
        };
        let pkcs8 = |inner: Vec<u8>| {
            let algid = key_algorithm(CurveId::P256);
            encode_sequence(&[encode_integer(&[0]), algid, encode_octet_string(&inner)].concat())
        };

        // Baseline: with and without the optional public key.
        for der in [
            sec1(Some(CurveId::P256), Some(&sk)),
            sec1(Some(CurveId::P256), None),
        ] {
            let k = BoxedEcdsaPrivateKey::from_sec1_der(&der).unwrap();
            assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
        }
        for inner in [
            sec1(None, None),
            sec1(None, Some(&sk)),
            sec1(Some(CurveId::P256), Some(&sk)),
        ] {
            let k = BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(inner)).unwrap();
            assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
        }

        // A public key belonging to a different scalar: rejected either way.
        let mismatched = sec1(Some(CurveId::P256), Some(&other));
        let refused = |read: Result<BoxedEcdsaPrivateKey, Error>, error| {
            assert_eq!(read.err(), Some(error));
        };
        refused(
            BoxedEcdsaPrivateKey::from_sec1_der(&mismatched),
            Error::InvalidKey,
        );
        refused(
            BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(mismatched.clone())),
            Error::InvalidKey,
        );

        // An inner [0] naming a different curve than the PKCS#8 parameter.
        let wrong_curve = sec1(Some(CurveId::P384), Some(&sk));
        refused(
            BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(wrong_curve)),
            Error::Malformed,
        );

        // Trailing data after either structure.
        let mut trailing = sec1(Some(CurveId::P256), Some(&sk));
        trailing.push(0x00);
        let more = Error::Der(crate::der::Error::TrailingData);
        refused(BoxedEcdsaPrivateKey::from_sec1_der(&trailing), more);
        let mut trailing8 = pkcs8(sec1(None, None));
        trailing8.extend_from_slice(&[0x00, 0x00]);
        refused(BoxedEcdsaPrivateKey::from_pkcs8_der(&trailing8), more);
        // ... and inside the SEC1 structure wrapped by PKCS#8.
        let mut inner_trailing = sec1(None, None);
        inner_trailing.push(0x05);
        refused(
            BoxedEcdsaPrivateKey::from_pkcs8_der(&pkcs8(inner_trailing)),
            more,
        );

        // The keys this crate emits still load.
        BoxedEcdsaPrivateKey::from_sec1_der(&sk.to_sec1_der()).unwrap();
        BoxedEcdsaPrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
    }

    /// Each fault in a key file is told as what it is.
    #[test]
    fn a_refused_key_says_why() {
        use crate::der::{Error as DerError, encode_bit_string, encode_context, tag};
        use crate::der::{encode_integer, encode_octet_string, encode_sequence};
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &[7]).unwrap();
        let sec1 = BoxedEcdsaPrivateKey::from_sec1_pem;
        let pkcs8 = BoxedEcdsaPrivateKey::from_pkcs8_pem;
        let label = Some(Error::Der(DerError::Pem));
        assert_eq!(sec1(&sk.to_pkcs8_pem()).err(), label);
        assert_eq!(pkcs8(&sk.to_sec1_pem()).err(), label);

        let key = |scalar: Vec<u8>, rest: &[Vec<u8>]| {
            let head = [encode_integer(&[1]), scalar].concat();
            BoxedEcdsaPrivateKey::from_sec1_der(&encode_sequence(&[head, rest.concat()].concat()))
        };
        let scalar = || encode_octet_string(&[7]);
        let curve = || encode_context(0, &CurveId::P256.to_ec_parameters_der());
        let point = |octets: &[u8]| encode_context(1, &encode_bit_string(octets));
        let public = sk.public_key().to_sec1();
        assert!(key(scalar(), &[curve(), point(&public)]).is_ok());
        assert!(key(scalar(), &[curve(), point(&compressed(public.clone()))]).is_ok());

        let tag_of_the_scalar = DerError::UnexpectedTag {
            expected: tag::OCTET_STRING,
            found: tag::INTEGER,
        };
        let refused = key(encode_integer(&[7]), &[curve()]);
        assert_eq!(refused.err(), Some(Error::Der(tag_of_the_scalar)));
        // Sound DER that does not say which curve it is.
        assert_eq!(key(scalar(), &[]).err(), Some(Error::Malformed));
        // Another scalar's point, none at all, one off the curve, and an unknown form.
        let mut off_curve = public.clone();
        off_curve[64] ^= 1;
        let mut hybrid = public.clone();
        hybrid[0] = 6 | (public[64] & 1);
        let mut other_root = compressed(public);
        other_root[0] ^= 1;
        for octets in [&other_root[..], &[], &off_curve, &hybrid] {
            let refused = key(scalar(), &[curve(), point(octets)]);
            assert_eq!(refused.err(), Some(Error::InvalidKey), "{octets:02x?}");
        }
    }

    /// Interop: load a P-256 PKCS#8 key generated by OpenSSL 3.x, both the
    /// plaintext `PRIVATE KEY` form and the PBES2 (PBKDF2 + AES-256-CBC)
    /// `ENCRYPTED PRIVATE KEY` form, and confirm both recover the same public
    /// key.
    #[test]
    fn ec_pkcs8_openssl_interop() {
        const PLAIN: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPWfLPOd/TFwWJTCr\n\
E5f4wo4KaaIPIAZWZMFAqEMjTfKhRANCAAQ2q5yE2IGZsOoMACF7A+349UNU4/bo\n\
HCwXnzad7AT3M3i/cpHzz4hQ5SamPVsiQHh79RPMIhptanrHl+IqHnZW\n\
-----END PRIVATE KEY-----\n";
        // PBES2 with PBKDF2-HMAC-SHA256 (100000 iterations) +
        // AES-256-CBC, generated by `openssl pkcs8 -topk8 -v2 aes-256-cbc
        // -iter 100000` (password "swordfish").
        const ENC: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
MIH1MGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBCY+UTuXFns/MwLo3Ki\n\
xoqQAgMBhqAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEED21Z94FK0DiNUk7\n\
kyKSLr4EgZBQ3Gv8EdxHAbYJW4EQErkkR2BQcDXl94uMRcxb9grTUueECvaCoOJ\n\
FN7ev05ViuIhHs4Nf8urHf8E9mS7xW18RnHM0LqbtkLBpFgOCM7v0JXWsyacSGg\n\
E2aHEj9+RUM5NRAvRB/ggKn1BUHMrJ1RRFpTJHBmL+XV9GJ8KiIeIyiCcogoils\n\
x2dqVh/sT12MnE=\n\
-----END ENCRYPTED PRIVATE KEY-----\n";
        let expected = from_hex(
            "0436ab9c84d88199b0ea0c00217b03edf8f54354e3f6e81c2c179f369dec04f733\
             78bf7291f3cf8850e526a63d5b2240787bf513cc221a6d6a7ac797e22a1e7656",
        );
        let plain = BoxedEcdsaPrivateKey::from_pkcs8_pem(PLAIN).unwrap();
        assert_eq!(plain.curve(), CurveId::P256);
        assert_eq!(plain.public_key().to_sec1(), expected);

        let enc = BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(ENC, b"swordfish").unwrap();
        assert_eq!(enc.public_key().to_sec1(), expected);
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(ENC, b"bad").is_err());
    }

    #[test]
    fn ec_encrypted_pkcs8_roundtrip() {
        let mut rng = crate::test_util::drbg(b"ec-pbes2", b"nonce");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let params = crate::der::pkcs8::pbes2::Pbes2Params {
            kdf: crate::der::pkcs8::pbes2::KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: crate::der::pkcs8::pbes2::CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        // PEM round-trip.
        let pem = sk
            .to_pkcs8_pem_encrypted(b"swordfish", &params, &mut rng)
            .unwrap();
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        let parsed = BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(&pem, b"swordfish").unwrap();
        assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
        // Wrong password is rejected.
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_pem_encrypted(&pem, b"wrong").is_err());
        // DER round-trip.
        let der = sk
            .to_pkcs8_der_encrypted(b"swordfish", &params, &mut rng)
            .unwrap();
        let parsed_der =
            BoxedEcdsaPrivateKey::from_pkcs8_der_encrypted(&der, b"swordfish").unwrap();
        assert_eq!(parsed_der.public_key().to_sec1(), sk.public_key().to_sec1());
        assert_eq!(
            BoxedEcdsaPrivateKey::from_pkcs8_der_encrypted(&der, b"wrong").err(),
            Some(Error::Decryption(
                crate::der::pkcs8::pbes2::Error::Decryption
            ))
        );
    }

    #[test]
    fn ecdh_p256_matches_const_generic() {
        // Boxed P-256 ECDH must agree with the const-generic implementation.
        let mut rng = crate::test_util::drbg(b"ecdh", b"n");
        let a = BoxedEcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let b = BoxedEcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let ab = a.diffie_hellman(&b.public_key()).unwrap();
        let ba = b.diffie_hellman(&a.public_key()).unwrap();
        assert_eq!(ab[..], ba[..]);
    }

    #[test]
    fn boxed_signature_r_s_accessors_roundtrip() {
        // Generate a real signature, then deconstruct/reconstruct via r/s.
        let mut rng = crate::test_util::drbg(b"sig-rs", b"n");
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let sk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let sig = sk.sign::<Sha256>(b"hello").unwrap();

            // r/s as integers round-trip via from_components.
            let rebuilt =
                BoxedEcdsaSignature::from_components(curve, sig.r().clone(), sig.s().clone())
                    .unwrap();
            assert_eq!(rebuilt, sig);

            // r_bytes/s_bytes concatenate to to_bytes(curve).
            let mut concat = sig.r_bytes();
            concat.extend_from_slice(&sig.s_bytes());
            assert_eq!(concat, sig.to_bytes());
        }
    }

    #[test]
    fn signature_curve_controls_encoding_and_verification() {
        use crate::der::{encode_integer, encode_sequence};

        let der = encode_sequence(&[encode_integer(&[0x7f; 40]), encode_integer(&[1])].concat());
        assert_eq!(
            BoxedEcdsaSignature::from_der(&der, CurveId::P256),
            Err(Error::Verification)
        );
        let sig = BoxedEcdsaSignature::from_der(&der, CurveId::P384).unwrap();
        assert_eq!(sig.r_bytes().len(), 48);
        assert_eq!(sig.s_bytes().len(), 48);
        assert_eq!(sig.to_bytes().len(), 96);
        assert_eq!(sig.to_der(), der);

        // Rebind small, canonical integers to another curve. Both orders
        // admit them, so only the curve identity distinguishes the signatures.
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &[1]).unwrap();
        let sig = sk.sign::<Sha256>(b"hello").unwrap();
        let der = sig.to_der();
        assert_eq!(
            BoxedEcdsaSignature::from_der(&der, CurveId::P256).unwrap(),
            sig
        );
        let other = BoxedEcdsaSignature::from_der(&der, CurveId::P384).unwrap();
        let pk = sk.public_key();
        assert_eq!(
            pk.verify::<Sha256>(b"hello", &other),
            Err(Error::Verification)
        );
        assert_eq!(
            pk.verify_with(&P256_ENGINE, Sha256::digest(b"hello").as_ref(), &other),
            Err(Error::Verification)
        );
    }

    use straumr_test_support::random::splitmix64;

    fn rand_bytes(state: &mut u64, len: usize) -> Vec<u8> {
        (0..len).map(|_| splitmix64(state) as u8).collect()
    }

    fn generic_sign<D: crate::hash::Digest>(
        sk: &BoxedEcdsaPrivateKey,
        h: &[u8],
    ) -> Result<(BoxedUint, BoxedUint), Error> {
        ecdsa::sign::<D, _, _>(&P256_ENGINE, &sk.d, h)
    }

    /// The P-256 fixed backend behind the runtime-curve API must be
    /// indistinguishable from the generic arithmetic they replace: the same
    /// public keys, signatures, verification verdicts and shared secrets.
    #[test]
    fn fixed_backends_match_generic() {
        use crate::hash::{Digest, Sha256, Sha512};
        let one = BoxedUint::from_u64(1);
        {
            let curve = CurveId::P256;
            let n = with_curve!(curve, |c| c.order());
            let mut st = 0x5eed_0000 ^ curve as u64;
            let mut scalars = vec![
                one.clone(),
                BoxedUint::from_u64(2),
                n.sub(&one),
                n.sub(&BoxedUint::from_u64(2)),
                n.shr_bits(1),
            ];
            while scalars.len() < 8 {
                let v = BoxedUint::from_be_bytes(&rand_bytes(&mut st, 32)).reduce(&n);
                if !v.is_zero() {
                    scalars.push(v);
                }
            }
            let peer = BoxedEcdhPrivateKey::from_bytes(curve, &rand_bytes(&mut st, 32))
                .unwrap()
                .public_key();
            for d in &scalars {
                let sk = BoxedEcdsaPrivateKey::from_bytes(curve, &d.to_be_bytes(32)).unwrap();
                let pk = sk.public_key();
                let (x, y) = ecdsa::public_key(&P256_ENGINE, &sk.d);
                let pk_generic = BoxedEcPublicKey { curve, x, y };
                assert_eq!(pk.to_sec1(), pk_generic.to_sec1(), "{curve:?} public key");

                let dh = BoxedEcdhPrivateKey::from(sk.clone());
                assert_eq!(
                    dh.diffie_hellman(&peer).unwrap()[..],
                    ecdsa::ecdh(&P256_ENGINE, &dh.d, &peer.x, &peer.y)[..],
                    "{curve:?} ECDH"
                );

                for len in [0usize, 20, 33, 64] {
                    let h = rand_bytes(&mut st, len);
                    // Raw signature, two nonce hashes.
                    let raw = generic_sign::<Sha256>(&sk, &h);
                    let sig = sk.sign_prehash::<Sha256>(&h);
                    assert_eq!(
                        sig.clone().map(|s| (s.r, s.s)),
                        raw.clone(),
                        "{curve:?} sign len {len}"
                    );
                    let raw512 = generic_sign::<Sha512>(&sk, &h);
                    let sig512 = sk.sign_prehash::<Sha512>(&h).map(|s| (s.r, s.s));
                    assert_eq!(sig512, raw512, "{curve:?} sign/SHA-512 len {len}");
                    // Verification verdicts.
                    let sig = sig.unwrap();
                    let neg_s =
                        BoxedEcdsaSignature::from_components(curve, sig.r.clone(), n.sub(&sig.s))
                            .unwrap();
                    let other_h = Sha256::digest(&h);
                    let mut cases = vec![
                        (sig.clone(), h.clone()),
                        (neg_s.clone(), h.clone()),
                        (sig.clone(), other_h.as_ref().to_vec()),
                    ];
                    for (r, s) in [
                        (sig.r.add(&one), sig.s.clone()),
                        (sig.r.clone(), sig.s.add(&one)),
                        (BoxedUint::zero(4), sig.s.clone()),
                        (sig.r.clone(), BoxedUint::zero(4)),
                        (n.clone(), sig.s.clone()),
                        (sig.r.clone(), n.clone()),
                        (n.sub(&one), sig.s.clone()),
                        (sig.r.add(&n), sig.s.clone()),
                    ] {
                        let out_of_range = !in_range(&r, &n) || !in_range(&s, &n);
                        match BoxedEcdsaSignature::from_components(curve, r, s) {
                            Ok(candidate) => {
                                assert!(!out_of_range);
                                cases.push((candidate, h.clone()));
                            }
                            Err(error) => {
                                assert!(out_of_range);
                                assert_eq!(error, Error::Verification);
                            }
                        }
                    }
                    for (i, (cand, msg)) in cases.iter().enumerate() {
                        assert_eq!(
                            pk.verify_prehash(msg, cand),
                            ecdsa::verify(&P256_ENGINE, &pk.x, &pk.y, msg, &cand.r, &cand.s),
                            "{curve:?} verify case {i} len {len}"
                        );
                    }
                    assert!(pk.verify_prehash(&h, &sig).is_ok());
                    assert!(pk.verify_prehash(&h, &neg_s).is_ok());
                }
            }
        }
    }

    fn check_reduction<const L: usize, C: CurveArith<L>>(
        _: &C,
        v: &BoxedUint,
        m: &BoxedUint,
        expected: &BoxedUint,
    ) {
        use crate::ec::weierstrass::{narrow, widen};
        let reduced = narrow::<L>(v).reduce_once(&narrow(m));
        assert_eq!(&widen(&reduced), expected);
    }

    /// `ct_lt` / `reduce_once` against the bit-serial `lt` / `reduce` they
    /// replace, for every curve's order and field prime, on the edges of the
    /// `[0, 2n)` domain and a random sweep (including operands stored wider
    /// than the modulus, as a 64-byte digest is).
    #[test]
    fn reduce_once_matches_long_division() {
        let mut st = 0xd1ff_u64;
        for &curve in CurveId::ALL {
            let c = curve.oracle();
            // Both ECDSA x-coordinate reductions rely on this bound.
            let n = c.order();
            assert!(c.field_modulus().lt(&n.add(&n)), "{curve:?}");
            for m in [n, c.field_modulus()] {
                let one = BoxedUint::from_u64(1);
                let two_m = m.add(&m);
                let mut vals = vec![
                    BoxedUint::zero(1),
                    one.clone(),
                    m.sub(&one),
                    m.clone(),
                    m.add(&one),
                    two_m.sub(&one),
                    BoxedUint::from_limbs(vec![0; m.limbs() + 3]),
                ];
                for _ in 0..64 {
                    let bytes = rand_bytes(&mut st, 8 * m.limbs() + 8);
                    vals.push(BoxedUint::from_be_bytes(&bytes).reduce(&two_m));
                }
                for v in &vals {
                    assert_eq!(bool::from(v.ct_lt(&m)), v.lt(&m), "{curve:?}");
                    assert_eq!(bool::from(m.ct_lt(v)), m.lt(v), "{curve:?}");
                    let r = v.reduce_once(&m);
                    assert_eq!(r, v.reduce(&m), "{curve:?}");
                    assert_eq!(r.limbs(), m.limbs());
                    // The stack path receives only values fitting its limb width.
                    if v.bit_len() <= 64 * m.limbs() {
                        with_curve!(curve, |backend| check_reduction(backend, v, &m, &r));
                    }
                }
            }
        }
    }
    /// `to_bytes` returns the scalar at the curve's order width, left-padded,
    /// and round-trips through `from_bytes` for both boxed key types - on
    /// every width class (32, 48 and the 66-byte P-521), and for a scalar
    /// with leading zero bytes.
    #[test]
    fn private_scalar_to_bytes_fixed_width() {
        // RFC 6979 A.2.5 P-256 key.
        let d = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        assert_eq!(&**sk.to_bytes(), &d[..]);
        let ek = BoxedEcdhPrivateKey::from(sk.clone());
        assert_eq!(&**ek.to_bytes(), &d[..]);

        // A small scalar comes back zero-padded to the full order width.
        for (curve, width) in [
            (CurveId::P256, 32),
            (CurveId::P384, 48),
            (CurveId::P521, 66),
        ] {
            let sk = BoxedEcdsaPrivateKey::from_bytes(curve, &[0x01, 0x23]).unwrap();
            let b = sk.to_bytes();
            assert_eq!(b.len(), width, "{curve:?}");
            assert!(b[..width - 2].iter().all(|&x| x == 0));
            assert_eq!(&b[width - 2..], &[0x01, 0x23]);
            let ek = BoxedEcdhPrivateKey::from_bytes(curve, &b).unwrap();
            assert_eq!(*ek.to_bytes(), *b);

            let mut rng = crate::test_util::drbg(b"to_bytes", b"n");
            let sk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let b = sk.to_bytes();
            assert_eq!(b.len(), width);
            let back = BoxedEcdsaPrivateKey::from_bytes(curve, &b).unwrap();
            assert_eq!(back.public_key().to_sec1(), sk.public_key().to_sec1());
            let mut rng = crate::test_util::drbg(b"to_bytes-ecdh", b"n");
            let ek = BoxedEcdhPrivateKey::try_generate(curve, &mut rng).unwrap();
            let b = ek.to_bytes();
            assert_eq!(b.len(), width);
            let back = BoxedEcdhPrivateKey::from_bytes(curve, &b).unwrap();
            assert_eq!(back.public_key().to_sec1(), ek.public_key().to_sec1());
        }
    }

    /// The scalar `to_bytes` returns is the `privateKey` OCTET STRING of the
    /// SEC1 encoding.
    #[test]
    fn private_scalar_matches_sec1_octets() {
        let mut rng = crate::test_util::drbg(b"to_bytes-sec1", b"n");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P384, &mut rng).unwrap();
        let der = sk.to_sec1_der();
        let d = sk.to_bytes();
        // SEQUENCE { INTEGER 1, OCTET STRING d, ... }: the scalar follows
        // the 30 xx 02 01 01 04 30 header.
        let pos = der.windows(2).position(|w| w == [0x04, 48]).unwrap();
        assert_eq!(&der[pos + 2..pos + 2 + 48], &d[..]);
    }

    /// The SEC1 and PKCS#8 parsers check the version INTEGERs: SEC1 must be
    /// `ecPrivkeyVer1`, PKCS#8 v1 or v2.
    #[test]
    fn private_key_parsers_check_the_version() {
        let d: Vec<u8> = (1..=32u8).collect();
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        let public = sk.public_key().to_sec1();

        // SEQUENCE { INTEGER version, ... }: the version byte is at offset 4
        // (30 77 02 01 vv).
        let sec1 = sk.to_sec1_der();
        assert_eq!(sec1[2..5], [0x02, 0x01, 0x01]);
        for v in [0u8, 2, 0x7f] {
            let mut bad = sec1.clone();
            bad[4] = v;
            assert_eq!(
                BoxedEcdsaPrivateKey::from_sec1_der(&bad).err(),
                Some(Error::Malformed),
                "SEC1 version {v}"
            );
        }

        // PKCS#8: 30 81 93 02 01 vv - the version byte is at offset 5.
        let p8 = sk.to_pkcs8_der();
        assert_eq!(p8[3..6], [0x02, 0x01, 0x00]);
        // v2 (OneAsymmetricKey) goes with a public key in the PKCS#8 structure. The one
        // within the SEC1 structure is not it.
        let mut v2 = p8.clone();
        v2[5] = 1;
        assert_eq!(
            BoxedEcdsaPrivateKey::from_pkcs8_der(&v2).err(),
            Some(Error::Der(crate::der::Error::Truncated))
        );
        let with_public = |version, point: &[u8]| {
            let mut body = p8[3..].to_vec();
            body[2] = version;
            body.extend(crate::der::encode_tlv(0x81, &[&[0][..], point].concat()));
            crate::der::encode_sequence(&body)
        };
        let wrong = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &[1])
            .unwrap()
            .public_key()
            .to_sec1();
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_der(&with_public(1, &public)).is_ok());
        assert!(BoxedEcdsaPrivateKey::from_pkcs8_der(&with_public(0, &public)).is_err());
        assert_eq!(
            BoxedEcdsaPrivateKey::from_pkcs8_der(&with_public(1, &wrong)).err(),
            Some(Error::InvalidKey)
        );
        for v in [2u8, 0x7f] {
            let mut bad = p8.clone();
            bad[5] = v;
            assert_eq!(
                BoxedEcdsaPrivateKey::from_pkcs8_der(&bad).err(),
                Some(Error::Der(crate::der::Error::Malformed)),
                "PKCS#8 version {v}"
            );
        }
        // The inner SEC1 version, at the start of the privateKey OCTET
        // STRING (... 04 79 30 77 02 01 vv).
        let at = p8.len() - sec1.len() + 4;
        assert_eq!(p8[at - 2..=at], [0x02, 0x01, 0x01]);
        let mut bad = p8.clone();
        bad[at] = 0;
        assert_eq!(
            BoxedEcdsaPrivateKey::from_pkcs8_der(&bad).err(),
            Some(Error::Malformed)
        );
    }

    #[test]
    fn der_signature_components_must_be_nonzero_and_below_the_order() {
        use crate::der::{encode_integer, encode_sequence};

        for &curve in CurveId::ALL {
            let n = with_curve!(curve, |c| c.order());
            let max = n
                .sub(&BoxedUint::from_be_bytes(&[1]))
                .to_be_bytes(curve.order_len());
            let der = |r: &[u8], s: &[u8]| {
                encode_sequence(&[encode_integer(r), encode_integer(s)].concat())
            };
            assert!(BoxedEcdsaSignature::from_der(&der(&max, &max), curve).is_ok());

            for invalid in [&[0][..], &n.to_be_bytes(curve.order_len())] {
                for encoded in [der(invalid, &[1]), der(&[1], invalid)] {
                    assert_eq!(
                        BoxedEcdsaSignature::from_der(&encoded, curve),
                        Err(Error::Verification)
                    );
                }
            }
            let wide = vec![0xff; curve.order_len() + 1];
            for encoded in [der(&wide, &[1]), der(&[1], &wide)] {
                assert_eq!(
                    BoxedEcdsaSignature::from_der(&encoded, curve),
                    Err(Error::Verification)
                );
            }
        }
    }

    /// The private-key encoders' output is pinned byte for byte (captured
    /// before their temporaries were made wipe-on-drop).
    #[test]
    fn private_key_encodings_are_pinned() {
        let d: Vec<u8> = (1..=32u8).collect();
        let d_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let sec1_256 = [
            "30770201010420",
            d_hex,
            "a00a06082a8648ce3d030107a14403420004",
            "515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f",
            "4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354",
        ]
        .concat();
        let p8_256 = [
            "308193020100301306072a8648ce3d020106082a8648ce3d0301070479",
            &sec1_256,
        ]
        .concat();
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        assert_eq!(sk.to_sec1_der(), from_hex(&sec1_256));
        assert_eq!(sk.to_pkcs8_der(), from_hex(&p8_256));

        // P-521: the scalar is left-padded to the 66-byte order width.
        let sec1_521 = [
            "3081dc0201010442",
            &"00".repeat(34),
            d_hex,
            "a00706052b81040023a181890381860004",
            "00e0cc20a810bd546bef70c86a146a580bedebc7c26a89674de52eb8c6b95ab2",
            "5e149f3c99a437f91dfaf13d3d82b3aae1f0a2c08d9112c0ef4defb099b87562",
            "b61001fb28728578fbf97491819b8b6b25da2826a352605ed26eb0abfb841165",
            "60177f7887b327dd4d7d8df6f98d50e86e355db3e81ace9ebfba8a3417ee13f9",
            "4c608f67",
        ]
        .concat();
        let p8_521 = [
            "3081f7020100301006072a8648ce3d020106052b810400230481df",
            &sec1_521,
        ]
        .concat();
        let sk = BoxedEcdsaPrivateKey::from_bytes(CurveId::P521, &d).unwrap();
        assert_eq!(sk.to_sec1_der(), from_hex(&sec1_521));
        assert_eq!(sk.to_pkcs8_der(), from_hex(&p8_521));
        // The PEM bodies are the same bytes.
        assert_eq!(
            crate::der::pem_decode(&sk.to_sec1_pem(), "EC PRIVATE KEY").unwrap(),
            from_hex(&sec1_521)
        );
        assert_eq!(
            crate::der::pem_decode(&sk.to_pkcs8_pem(), "PRIVATE KEY").unwrap(),
            from_hex(&p8_521)
        );
    }
}
