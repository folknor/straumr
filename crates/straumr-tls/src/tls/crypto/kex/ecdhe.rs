//! ECDHE over one curve, for both versions and both roles. Nobody else reads the share of
//! a peer, so the same bad one is refused in the same way everywhere.

use crate::tls::error::Error;
use crate::tls::fault::{HandshakeMessage, KeyShareRule, ProtocolFault};
use crate::tls::groups::Curve;
use alloc::vec::Vec;
use straumr_crypto::ec::{self, EcdhPrivateKey, EcdhPublicKey, P256, P384};
use straumr_crypto::ec::{X25519PrivateKey, X25519PublicKey};
use straumr_crypto::rng::CryptoRng;
use straumr_crypto::{SecretBytes, SharedSecret};

/// Our ephemeral key on a curve that the negotiation has chosen. This is a handle, so moving it
/// leaves no scalar behind: the crypto key types own their scalar allocations.
pub(crate) enum EcdheKey {
    X25519(X25519PrivateKey),
    P256(EcdhPrivateKey<P256>),
    P384(EcdhPrivateKey<P384>),
}

pub(crate) struct Premaster(SecretBytes);
impl Premaster {
    pub(in crate::tls::crypto) fn bytes(&self) -> &[u8] {
        &self.0
    }
}
impl EcdheKey {
    pub(crate) fn premaster(
        &self,
        peer: &[u8],
        message: HandshakeMessage,
    ) -> Result<Premaster, Error> {
        self.agree(peer, message).map(Premaster)
    }

    pub(crate) fn generate(curve: Curve, rng: &mut impl CryptoRng) -> Result<Self, Error> {
        match curve {
            Curve::X25519 => X25519PrivateKey::try_generate(rng)
                .map(Self::X25519)
                .map_err(Error::Entropy),
            Curve::P256 => EcdhPrivateKey::try_generate(rng)
                .map(Self::P256)
                .map_err(Error::from),
            Curve::P384 => EcdhPrivateKey::try_generate(rng)
                .map(Self::P384)
                .map_err(Error::from),
        }
    }

    /// Our public key as it is sent. Points are uncompressed (RFC 8446 section 4.2.8.2, RFC
    /// 8422 section 5.4.1).
    pub(crate) fn share(&self) -> Vec<u8> {
        match self {
            Self::X25519(key) => key.public_key().as_bytes().to_vec(),
            Self::P256(key) => key.public_key().to_sec1(),
            Self::P384(key) => key.public_key().to_sec1(),
        }
    }

    /// The secret with the owner of the share `peer`, from [`agree_x25519`] or [`agree_on`].
    pub(super) fn agree(
        &self,
        peer: &[u8],
        message: HandshakeMessage,
    ) -> Result<SecretBytes, Error> {
        match self {
            Self::X25519(key) => agree_x25519(key, peer, message).map(SharedSecret::into_bytes),
            Self::P256(key) => agree_on(key, peer, message).map(SharedSecret::into_bytes),
            Self::P384(key) => agree_on(key, peer, message).map(SharedSecret::into_bytes),
        }
    }
}

// `message` is what a share came in, for the error. Whatever is wrong with `peer` is
// `illegal_parameter`. Its length too: the message was in order, and the length does not go with
// the group that it names. RFC 10024 section 4.2 has the same for the hybrids.

/// The secret with the owner of the X25519 share `peer`.
pub(super) fn agree_x25519(
    key: &X25519PrivateKey,
    peer: &[u8],
    message: HandshakeMessage,
) -> Result<SharedSecret<X25519PublicKey>, Error> {
    let refuse = |rule| ProtocolFault::KeyShare(message, rule);
    let peer = peer.try_into().map_err(|_| refuse(KeyShareRule::Length))?;
    key.diffie_hellman(&X25519PublicKey::from_bytes(peer))
        .map_err(|_| refuse(KeyShareRule::NoSecret).into())
}

/// The secret with the owner of the point `peer`, which is the x-coordinate at the full width of
/// the field (RFC 8446 section 7.4.2, RFC 8422 section 5.10).
pub(super) fn agree_on<C: ec::Curve>(
    key: &EcdhPrivateKey<C>,
    peer: &[u8],
    message: HandshakeMessage,
) -> Result<SharedSecret<EcdhPublicKey<C>>, Error> {
    let peer = EcdhPublicKey::from_uncompressed_sec1(peer).map_err(|error| {
        let rule = match error {
            ec::Error::PointLength => KeyShareRule::Length,
            ec::Error::PointTag => KeyShareRule::Form,
            _ => KeyShareRule::Point,
        };
        ProtocolFault::KeyShare(message, rule)
    })?;
    Ok(key.diffie_hellman(&peer))
}

#[cfg(test)]
impl Premaster {
    pub(crate) fn fixture(bytes: &[u8]) -> Self {
        Self(SecretBytes::new(bytes.to_vec().into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_crypto::ec::{CurveId, EcPublicKey};
    use straumr_crypto::hash::Sha256;
    use straumr_test_crypto::FixtureDrbg;

    /// With the length of a share and of a secret, and what the points are on.
    const CURVES: [(Curve, usize, usize, Option<CurveId>); 3] = [
        (Curve::X25519, 32, 32, None),
        (Curve::P256, 65, 32, Some(CurveId::P256)),
        (Curve::P384, 97, 48, Some(CurveId::P384)),
    ];

    const CKE: HandshakeMessage = HandshakeMessage::ClientKeyExchange;

    fn rng(tag: &[u8]) -> FixtureDrbg<Sha256> {
        straumr_test_crypto::drbg(tag, b"ecdhe-tests")
    }

    #[test]
    fn both_ends_agree() {
        let mut rng = rng(b"agree");
        for (curve, share, secret, _) in CURVES {
            let [ours, theirs] = [(); 2].map(|()| EcdheKey::generate(curve, &mut rng).unwrap());
            assert_eq!(ours.share().len(), share);
            let agreed = ours.agree(&theirs.share(), CKE).unwrap();
            assert_eq!(agreed.len(), secret);
            assert_eq!(*agreed, *theirs.agree(&ours.share(), CKE).unwrap());
        }
    }

    #[test]
    fn every_bad_share_is_an_illegal_parameter() {
        let mut rng = rng(b"bad");
        for (curve, length, _, points) in CURVES {
            let key = EcdheKey::generate(curve, &mut rng).unwrap();
            let good = key.share();
            let zeros = match points {
                None => KeyShareRule::NoSecret,
                Some(_) => KeyShareRule::Form,
            };
            let mut bad = alloc::vec![
                (Vec::new(), KeyShareRule::Length),
                (good[..length - 1].to_vec(), KeyShareRule::Length),
                ([&good[..], &[0]].concat(), KeyShareRule::Length),
                (alloc::vec![0; length], zeros),
            ];
            if let Some(id) = points {
                let changed = |change: &dyn Fn(&mut Vec<u8>)| {
                    let mut share = good.clone();
                    change(&mut share);
                    share
                };
                let field = id.field_len();
                let compressed = changed(&|share| {
                    share[0] = 2 | (share[length - 1] & 1);
                    share.truncate(1 + field);
                });
                assert!(EcPublicKey::from_sec1(id, &compressed).is_ok());
                bad.extend([
                    // The length comes first.
                    (compressed, KeyShareRule::Length),
                    (changed(&|share| share[0] = 2), KeyShareRule::Form),
                    // (0, 0) is on no curve with a nonzero b.
                    (changed(&|share| share[1..].fill(0)), KeyShareRule::Point),
                    // No element of the field.
                    (
                        changed(&|share| share[1..=field].fill(0xff)),
                        KeyShareRule::Point,
                    ),
                    // Off the curve.
                    (
                        changed(&|share| share[length - 1] ^= 1),
                        KeyShareRule::Point,
                    ),
                ]);
            }
            for (share, rule) in bad {
                let refused = key.agree(&share, CKE).unwrap_err();
                let expected = Error::Protocol(ProtocolFault::KeyShare(CKE, rule));
                assert_eq!(refused, expected, "{curve:?} {share:?}");
                assert_eq!(refused.alert().as_u8(), 47);
            }
        }
    }
}
