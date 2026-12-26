//! ECDHE over one curve, for both versions and both roles. Nobody else reads the share of
//! a peer, so the same bad one is refused in the same way everywhere.

use crate::tls::Error;
use crate::tls::codec::NamedGroup;
use alloc::{boxed::Box, vec::Vec};
use straumr_crypto::Zeroizing;
use straumr_crypto::ec::x25519::{X25519PrivateKey, X25519PublicKey};
use straumr_crypto::ec::{BoxedEcPublicKey, BoxedEcdhPrivateKey, CurveId};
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
        match group {
            NamedGroup::X25519 => Some(Self::X25519),
            NamedGroup::SECP256R1 => Some(Self::Nist(CurveId::P256)),
            NamedGroup::SECP384R1 => Some(Self::Nist(CurveId::P384)),
            _ => None,
        }
    }
}

/// Our ephemeral key. This is a handle, so moving it leaves no scalar behind: that of
/// X25519 is boxed for it, and those of the NIST curves have an allocation of their own.
pub(crate) enum EcdheKey {
    X25519(Box<X25519PrivateKey>),
    Nist(BoxedEcdhPrivateKey),
}

impl EcdheKey {
    pub(crate) fn generate(
        curve: Curve,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        match curve {
            Curve::X25519 => {
                X25519PrivateKey::try_generate(rng).map(|key| Self::X25519(Box::new(key)))
            }
            Curve::Nist(curve) => BoxedEcdhPrivateKey::try_generate(curve, rng).map(Self::Nist),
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
    /// Whatever is wrong with `peer` is `illegal_parameter`. Its length too: the message was
    /// in order, and the length does not go with the group that it names. RFC 10024 section
    /// 4.2 has the same for the hybrids.
    pub(crate) fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Self::X25519(key) => {
                let peer = peer.try_into().map_err(|_| Error::IllegalParameter)?;
                // Fails for a point of small order, whose secret is zero (RFC 7748
                // section 6.1).
                let secret = key
                    .diffie_hellman(&X25519PublicKey::from_bytes(peer))
                    .map_err(|_| Error::IllegalParameter)?;
                Ok(secret.to_vec().into())
            }
            Self::Nist(key) => {
                // `from_sec1` also takes the compressed forms, which TLS does not have. So
                // the form and the length come first.
                let curve = key.curve();
                if peer.len() != 1 + 2 * curve.field_len() || peer[0] != 0x04 {
                    return Err(Error::IllegalParameter);
                }
                let peer = BoxedEcPublicKey::from_sec1(curve, peer)
                    .map_err(|_| Error::IllegalParameter)?;
                // Fails for the identity alone, which a point on a curve of prime order and a
                // scalar in `[1, n-1]` cannot give.
                key.diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_crypto::{hash::Sha256, rng::HmacDrbg};

    /// P-521 as well, which no group has.
    const CURVES: [(Curve, usize, usize); 4] = [
        (Curve::X25519, 32, 32),
        (Curve::Nist(CurveId::P256), 65, 32),
        (Curve::Nist(CurveId::P384), 97, 48),
        (Curve::Nist(CurveId::P521), 133, 66),
    ];

    fn rng(tag: &[u8]) -> HmacDrbg<Sha256> {
        crate::test_util::drbg(tag, b"ecdhe-tests")
    }

    #[test]
    fn both_ends_agree() {
        let mut rng = rng(b"agree");
        for (curve, share, secret) in CURVES {
            let [ours, theirs] = [(); 2].map(|()| EcdheKey::generate(curve, &mut rng).unwrap());
            assert_eq!(ours.share().len(), share);
            let agreed = ours.agree(&theirs.share()).unwrap();
            assert_eq!(agreed.len(), secret);
            assert_eq!(*agreed, *theirs.agree(&ours.share()).unwrap());
        }
    }

    #[test]
    fn every_bad_share_is_an_illegal_parameter() {
        let mut rng = rng(b"bad");
        for (curve, length, _) in CURVES {
            let key = EcdheKey::generate(curve, &mut rng).unwrap();
            let good = key.share();
            let mut bad = alloc::vec![
                Vec::new(),
                good[..length - 1].to_vec(),
                [&good[..], &[0]].concat(),
                alloc::vec![0; length],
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
                assert!(BoxedEcPublicKey::from_sec1(id, &compressed).is_ok());
                bad.extend([
                    compressed,
                    changed(&|share| share[0] = 2),
                    // (0, 0) is on no curve with a nonzero b.
                    changed(&|share| share[1..].fill(0)),
                    // No element of the field.
                    changed(&|share| share[1..=field].fill(0xff)),
                    // Off the curve.
                    changed(&|share| share[length - 1] ^= 1),
                ]);
            }
            for share in bad {
                let result = key.agree(&share).map(|_| ());
                assert_eq!(result, Err(Error::IllegalParameter), "{curve:?} {share:?}");
            }
        }
    }
}
