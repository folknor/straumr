//! ECDHE over one curve, for both versions and both roles. Nobody else reads the share of
//! a peer, so the same bad one is refused in the same way everywhere.

use crate::tls::codec::NamedGroup;
use crate::tls::{Error, HandshakeMessage, InternalFault, KeyShareRule, ProtocolFault};
use alloc::{boxed::Box, vec::Vec};
use straumr_crypto::Zeroizing;
use straumr_crypto::ec::{CurveId, EcPublicKey, EcdhPrivateKey};
use straumr_crypto::ec::{X25519PrivateKey, X25519PublicKey};
use straumr_crypto::rng::{CryptoRng, RngCore};

/// What an exchange, or the classical half of a hybrid, is done over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Curve {
    X25519,
    Nist(CurveId),
}

impl Curve {
    /// `None` for a hybrid and for a group that is not implemented.
    pub(crate) fn of(group: NamedGroup) -> Option<Self> {
        use crate::tls::groups::Exchange;
        match crate::tls::NamedGroup::from_wire(group)?.exchange() {
            Exchange::Classical(curve) => Some(curve),
            Exchange::Kem768ThenX | Exchange::P384ThenKem1024 => None,
        }
    }
}

/// Our ephemeral key. This is a handle, so moving it leaves no scalar behind: that of
/// X25519 is boxed for it, and those of the NIST curves have an allocation of their own.
pub(crate) enum EcdheKey {
    X25519(Box<X25519PrivateKey>),
    Nist(EcdhPrivateKey),
}

pub(super) struct P384Secret(Zeroizing<Vec<u8>>);
impl P384Secret {
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl EcdheKey {
    pub(super) fn agree_p384(
        &self,
        peer: &[u8],
        message: HandshakeMessage,
    ) -> Result<P384Secret, Error> {
        if !matches!(self,Self::Nist(key) if key.curve()==CurveId::P384) {
            return Err(Error::Internal(InternalFault::KeyExchangeCurve));
        }
        self.agree(peer, message).map(P384Secret)
    }
    pub(super) fn agree_x25519(
        &self,
        peer: &[u8],
        message: HandshakeMessage,
    ) -> Result<straumr_crypto::SharedSecret<X25519PublicKey, 32>, Error> {
        let Self::X25519(key) = self else {
            return Err(Error::Internal(InternalFault::KeyExchangeCurve));
        };
        let refuse = |rule| ProtocolFault::KeyShare(message, rule);
        let peer = peer.try_into().map_err(|_| refuse(KeyShareRule::Length))?;
        key.diffie_hellman(&X25519PublicKey::from_bytes(peer))
            .map_err(|_| refuse(KeyShareRule::NoSecret).into())
    }

    pub(crate) fn generate(
        curve: Curve,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        match curve {
            Curve::X25519 => {
                X25519PrivateKey::try_generate(rng).map(|key| Self::X25519(Box::new(key)))
            }
            Curve::Nist(curve) => EcdhPrivateKey::try_generate(curve, rng).map(Self::Nist),
        }
        .map_err(Error::Entropy)
    }

    /// Our public key as it is sent. Points are uncompressed (RFC 8446 section 4.2.8.2, RFC
    /// 8422 section 5.4.1).
    pub(crate) fn share(&self) -> Vec<u8> {
        match self {
            Self::X25519(key) => key.public_key().as_bytes().to_vec(),
            Self::Nist(key) => key.public_key().to_sec1(),
        }
    }

    /// The secret with the owner of the share `peer`, which for a point is its x-coordinate
    /// at the full width of the field (RFC 8446 section 7.4.2, RFC 8422 section 5.10).
    ///
    /// `message` is what the share came in, for the error.
    /// Whatever is wrong with `peer` is `illegal_parameter`. Its length too: the message was
    /// in order, and the length does not go with the group that it names. RFC 10024 section
    /// 4.2 has the same for the hybrids.
    pub(crate) fn agree(
        &self,
        peer: &[u8],
        message: HandshakeMessage,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let refuse = |rule| ProtocolFault::KeyShare(message, rule);
        match self {
            Self::X25519(_) => Ok(self.agree_x25519(peer, message)?.to_vec().into()),
            Self::Nist(key) => {
                // `from_sec1` also takes the compressed forms, which TLS does not have. So
                // the form and the length come first.
                let curve = key.curve();
                if peer.len() != curve.uncompressed_point_len() {
                    return Err(refuse(KeyShareRule::Length).into());
                }
                if !curve.is_uncompressed_point_encoding(peer) {
                    return Err(refuse(KeyShareRule::Form).into());
                }
                let peer =
                    EcPublicKey::from_sec1(curve, peer).map_err(|_| refuse(KeyShareRule::Point))?;
                // Fails for a point of another curve alone, and this one was read for ours. The
                // identity cannot come out of a point on a curve of prime order and a scalar in
                // `[1, n-1]`.
                key.diffie_hellman(&peer)
                    .map_err(|_| Error::Internal(InternalFault::KeyExchangeCurve))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::FixtureDrbg;
    use straumr_crypto::hash::Sha256;

    /// P-521 as well, which no group has.
    const CURVES: [(Curve, usize, usize); 4] = [
        (Curve::X25519, 32, 32),
        (Curve::Nist(CurveId::P256), 65, 32),
        (Curve::Nist(CurveId::P384), 97, 48),
        (Curve::Nist(CurveId::P521), 133, 66),
    ];

    const CKE: HandshakeMessage = HandshakeMessage::ClientKeyExchange;

    fn rng(tag: &[u8]) -> FixtureDrbg<Sha256> {
        crate::test_util::drbg(tag, b"ecdhe-tests")
    }

    #[test]
    fn both_ends_agree() {
        let mut rng = rng(b"agree");
        for (curve, share, secret) in CURVES {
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
        for (curve, length, _) in CURVES {
            let key = EcdheKey::generate(curve, &mut rng).unwrap();
            let good = key.share();
            let zeros = match curve {
                Curve::X25519 => KeyShareRule::NoSecret,
                Curve::Nist(_) => KeyShareRule::Form,
            };
            let mut bad = alloc::vec![
                (Vec::new(), KeyShareRule::Length),
                (good[..length - 1].to_vec(), KeyShareRule::Length),
                ([&good[..], &[0]].concat(), KeyShareRule::Length),
                (alloc::vec![0; length], zeros),
            ];
            if let Curve::Nist(id) = curve {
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
