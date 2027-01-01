//! Key agreement on a prime curve that the type names. Two keys on different curves do not fit
//! together, so an agreement cannot fail. Whoever learns the curve from a message chooses the
//! type once, there.

use super::curves::{
    CurveId, P256_ENGINE, P256Params, P384_ENGINE, P384Params, P521_ENGINE, P521Params, PointOn,
};
use super::values::{Affine, Sec1Point, SecretScalar};
use super::{CurveMismatch, EcPublicKey, Error};
use crate::rng::{CryptoRng, RngError};
use crate::secret::{Agreement, SharedSecret};
use alloc::vec::Vec;

mod backend {
    use super::*;

    /// The arithmetic of a curve. Out of this crate nobody can name it, so nobody can
    /// implement [`Curve`](super::Curve).
    pub trait Backend: Sized + 'static {
        type Secret: Clone;
        type Point: Clone;

        fn draw<R: CryptoRng>(rng: &mut R) -> Result<Self::Secret, RngError>;
        fn public(secret: &Self::Secret) -> Self::Point;
        /// Writes the secret, as wide as the field.
        fn agree(secret: &Self::Secret, peer: &Self::Point, out: &mut [u8]);

        fn read_uncompressed(bytes: &[u8]) -> Result<Self::Point, Error>;
        fn to_sec1(point: &Self::Point) -> Vec<u8>;
        fn from_any(key: &EcPublicKey) -> Option<Self::Point>;
        fn into_any(point: Self::Point) -> EcPublicKey;

        #[cfg(test)]
        fn read_secret(octets: &[u8]) -> Option<Self::Secret>;
        #[cfg(test)]
        fn secret_octets(secret: &Self::Secret) -> crate::SecretBytes;
    }
}
use backend::Backend;

/// A curve that a type names: [`P256`], [`P384`] or [`P521`]. [`CurveId`] is for a curve that
/// is known only at run time.
pub trait Curve: Backend {
    /// The same curve as a value.
    const ID: CurveId;
}

// A wrong number of limbs or a wrong engine for the parameters does not compile.
macro_rules! curves {
    ($($(#[$meta:meta])* $name:ident in $module:ident($params:ident, $limbs:literal, $engine:ident);)+) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, Debug)]
        pub enum $name {}

        impl Curve for $name {
            const ID: CurveId = CurveId::$name;
        }

        /// The values of the curve. Their own types are private to `ec`, and those of a
        /// public trait cannot be.
        mod $module {
            use super::*;
            #[derive(Clone)]
            pub struct Secret(pub(super) SecretScalar<$params, $limbs>);
            #[derive(Clone)]
            pub struct Point(pub(super) Affine<$params, $limbs>);
        }

        impl Backend for $name {
            type Secret = $module::Secret;
            type Point = $module::Point;

            fn draw<R: CryptoRng>(rng: &mut R) -> Result<Self::Secret, RngError> {
                SecretScalar::try_generate(rng).map($module::Secret)
            }
            fn public(secret: &Self::Secret) -> Self::Point {
                $module::Point(secret.0.public_point(&$engine))
            }
            fn agree(secret: &Self::Secret, peer: &Self::Point, out: &mut [u8]) {
                secret.0.ecdh(&$engine, &peer.0, out);
            }

            fn read_uncompressed(bytes: &[u8]) -> Result<Self::Point, Error> {
                Affine::from_sec1(Sec1Point::uncompressed(bytes, Self::ID.field_len())?)
                    .map($module::Point)
            }
            fn to_sec1(point: &Self::Point) -> Vec<u8> {
                point.0.to_sec1()
            }
            fn from_any(key: &EcPublicKey) -> Option<Self::Point> {
                match key.point() {
                    PointOn::$name(point) => Some($module::Point(point.clone())),
                    _ => None,
                }
            }
            fn into_any(point: Self::Point) -> EcPublicKey {
                EcPublicKey::from_point(PointOn::$name(point.0))
            }

            #[cfg(test)]
            fn read_secret(octets: &[u8]) -> Option<Self::Secret> {
                SecretScalar::from_be_bytes(octets).map($module::Secret)
            }
            #[cfg(test)]
            fn secret_octets(secret: &Self::Secret) -> crate::SecretBytes {
                secret.0.to_be_bytes()
            }
        }

        #[cfg(test)]
        const _: () = <EcdhPrivateKey<$name> as crate::secret_debug::Check<_>>::OK;
    )+};
}

curves! {
    /// NIST P-256, for [`EcdhPrivateKey`].
    P256 in p256(P256Params, 4, P256_ENGINE);
    /// NIST P-384, for [`EcdhPrivateKey`].
    P384 in p384(P384Params, 6, P384_ENGINE);
    /// NIST P-521, for [`EcdhPrivateKey`].
    P521 in p521(P521Params, 9, P521_ENGINE);
}

/// An ECDH private key on the curve `C`.
///
/// ```
/// use straumr_base::entropy::OsRng;
/// use straumr_crypto::ec::{EcdhPrivateKey, EcdhPublicKey, P384};
///
/// let ours = EcdhPrivateKey::<P384>::try_generate(&mut OsRng)?;
/// let theirs = EcdhPrivateKey::<P384>::try_generate(&mut OsRng)?;
/// // What the peer sends.
/// let share = theirs.public_key().to_sec1();
/// let peer = EcdhPublicKey::<P384>::from_uncompressed_sec1(&share)?;
/// let secret = ours.diffie_hellman(&peer);
/// assert_eq!(secret[..], theirs.diffie_hellman(&ours.public_key())[..]);
/// # Ok::<_, Box<dyn std::error::Error>>(())
/// ```
///
/// Keys on two curves do not fit together:
///
/// ```compile_fail,E0308
/// use straumr_crypto::ec::{EcdhPrivateKey, EcdhPublicKey, P256, P384};
/// fn mixed(ours: &EcdhPrivateKey<P384>, peer: &EcdhPublicKey<P256>) {
///     let _ = ours.diffie_hellman(peer);
/// }
/// ```
pub struct EcdhPrivateKey<C: Curve>(C::Secret);

/// A point on the curve `C` to agree on a secret with. It has been checked to be one, and is
/// not the identity. An [`EcPublicKey`] can become one if it is on that curve.
pub struct EcdhPublicKey<C: Curve>(C::Point);

impl<C: Curve> EcdhPrivateKey<C> {
    /// Generates a new private key from `rng`.
    ///
    /// Returns the entropy source's error on failure.
    /// Returns [`RngError::RetryLimitExceeded`] if all allowed draws are rejected.
    pub fn try_generate<R: CryptoRng>(rng: &mut R) -> Result<Self, RngError> {
        C::draw(rng).map(Self)
    }

    /// The public key `d * G` to send to the peer.
    pub fn public_key(&self) -> EcdhPublicKey<C> {
        EcdhPublicKey(C::public(&self.0))
    }

    /// The ECDH shared secret with `peer`: the affine x-coordinate of `d * peer`,
    /// big-endian, [`CurveId::field_len`] bytes.
    pub fn diffie_hellman(&self, peer: &EcdhPublicKey<C>) -> SharedSecret<EcdhPublicKey<C>> {
        SharedSecret::fill(|out| C::agree(&self.0, &peer.0, out))
    }
}

#[cfg(test)]
impl<C: Curve> EcdhPrivateKey<C> {
    /// Reads a big-endian scalar.
    pub(crate) fn from_bytes(octets: &[u8]) -> Result<Self, Error> {
        C::read_secret(octets).map(Self).ok_or(Error::InvalidKey)
    }

    /// The scalar, [`CurveId::order_len`] bytes wide.
    pub(crate) fn to_bytes(&self) -> crate::SecretBytes {
        C::secret_octets(&self.0)
    }
}

impl<C: Curve> Clone for EcdhPrivateKey<C> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<C: Curve> straumr_base::wipe::ZeroizeOnDrop for EcdhPrivateKey<C> {}

impl<C: Curve> EcdhPublicKey<C> {
    /// Reads an uncompressed SEC 1 point. Checks length before form, then coordinates.
    pub fn from_uncompressed_sec1(bytes: &[u8]) -> Result<Self, Error> {
        C::read_uncompressed(bytes).map(Self)
    }

    /// Encodes the key as an uncompressed SEC 1 point.
    pub fn to_sec1(&self) -> Vec<u8> {
        C::to_sec1(&self.0)
    }
}

impl<C: Curve> Clone for EcdhPublicKey<C> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<C: Curve> core::fmt::Debug for EcdhPublicKey<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdhPublicKey")
            .field("curve", &C::ID)
            .finish_non_exhaustive()
    }
}

/// Fails if the key is on another curve.
impl<C: Curve> TryFrom<&EcPublicKey> for EcdhPublicKey<C> {
    type Error = CurveMismatch;
    fn try_from(key: &EcPublicKey) -> Result<Self, CurveMismatch> {
        C::from_any(key).map(Self).ok_or(CurveMismatch)
    }
}

impl<C: Curve> From<EcdhPublicKey<C>> for EcPublicKey {
    fn from(key: EcdhPublicKey<C>) -> Self {
        C::into_any(key.0)
    }
}

impl<C: Curve> Agreement for EcdhPublicKey<C> {
    const SECRET_LEN: usize = C::ID.field_len();
}

/// Runs something for the curve that a [`CurveId`] names, with that curve as the type `$c`.
#[cfg(test)]
macro_rules! on_named_curve {
    ($id:expr, $c:ident => $body:expr) => {
        match $id {
            $crate::ec::CurveId::P256 => {
                type $c = $crate::ec::P256;
                $body
            }
            $crate::ec::CurveId::P384 => {
                type $c = $crate::ec::P384;
                $body
            }
            $crate::ec::CurveId::P521 => {
                type $c = $crate::ec::P521;
                $body
            }
        }
    };
}
#[cfg(test)]
pub(crate) use on_named_curve;
