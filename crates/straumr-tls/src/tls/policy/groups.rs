//! Which groups each profile has, and which a client shares keys for.
//!
//! The engines get lists for their role and version. An empty list means nothing special to them.

use crate::tls::groups::{Group12, NamedGroup};
use alloc::vec::Vec;

/// Each private policy starts with exactly one hybrid. Narrowing a policy
/// cannot switch to the other one or permit a fallback.
///
/// Each choice pairs ML-KEM with a curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateExchange {
    /// For a peer that does not have the other, and for the least work. If a 256-bit curve
    /// gives no protection any more, the secret rests on ML-KEM-768 alone.
    X25519MlKem768,
    /// The default combines ML-KEM-1024 with P-384, also the private signature default.
    Secp384r1MlKem1024,
}

impl PrivateExchange {
    pub(super) const fn groups(self) -> &'static [NamedGroup] {
        match self {
            Self::X25519MlKem768 => &[NamedGroup::X25519MlKem768],
            Self::Secp384r1MlKem1024 => &[NamedGroup::Secp384r1MlKem1024],
        }
    }
}

/// What a client offers by default, best first.
///
/// P-256 is here for TLS 1.2, where this list also limits the curves of
/// certificates: without it a server that has only a P-256 certificate
/// cannot be reached.
pub(crate) const CLIENT: [NamedGroup; 5] = [
    SERVER[0],
    SERVER[1],
    SERVER[2],
    NamedGroup::X25519,
    NamedGroup::Secp256r1,
];

/// Both public roles prefer the same hybrids and P-384. The server refuses
/// standalone 256-bit curves even in TLS 1.2, where its signature does not
/// cover the client's list. Certificate keys follow the client's offer.
pub(crate) const SERVER: [NamedGroup; 3] = [
    NamedGroup::X25519MlKem768,
    NamedGroup::Secp384r1MlKem1024,
    NamedGroup::Secp384r1,
];

/// The groups that the first ClientHello of a client offering `offer` has key
/// shares for by default, in the order of the offer (RFC 8446 section 4.2.8). A policy can
/// leave some of them out.
///
/// Defer the larger hybrid to a retry when we already send the smaller one.
/// Never invite selection of a standalone 256-bit curve beside a stronger group.
pub(crate) fn first_shares(offer: &[NamedGroup]) -> Vec<NamedGroup> {
    use NamedGroup::{Secp384r1MlKem1024, X25519MlKem768};
    let defer_large = offer.contains(&X25519MlKem768);
    let mut shares = filtered(offer, |g| {
        !g.is_256_bit_curve() && !(defer_large && g == Secp384r1MlKem1024)
    });
    if shares.is_empty() {
        shares.extend(offer.first());
    }
    shares
}

fn filtered(groups: &[NamedGroup], keep: impl Fn(NamedGroup) -> bool) -> Vec<NamedGroup> {
    groups.iter().copied().filter(|&g| keep(g)).collect()
}

pub(crate) fn in_tls12(groups: &[NamedGroup]) -> Vec<NamedGroup> {
    groups
        .iter()
        .filter_map(|g| g.tls12())
        .map(Group12::name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::NamedGroup::{
        Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519, X25519MlKem768,
    };

    #[test]
    fn each_role_has_its_own_defaults() {
        let client = CLIENT;
        assert_eq!(
            client,
            [
                X25519MlKem768,
                Secp384r1MlKem1024,
                Secp384r1,
                X25519,
                Secp256r1
            ]
        );
        assert_eq!(first_shares(&client), [X25519MlKem768, Secp384r1]);
        assert_eq!(in_tls12(&client), [Secp384r1, X25519, Secp256r1]);
        let server = SERVER;
        assert_eq!(server, [X25519MlKem768, Secp384r1MlKem1024, Secp384r1]);
        assert_eq!(in_tls12(&server), [Secp384r1]);
    }

    /// Every way to order any of the groups.
    fn offers() -> Vec<Vec<NamedGroup>> {
        let mut all = alloc::vec![Vec::new()];
        let mut next = 0;
        while next < all.len() {
            for group in NamedGroup::ALL {
                if !all[next].contains(&group) {
                    let mut longer = all[next].clone();
                    longer.push(group);
                    all.push(longer);
                }
            }
            next += 1;
        }
        all.remove(0);
        all
    }

    #[test]
    fn default_shares_never_speculate_on_a_256_bit_curve_beside_a_better_group() {
        let offers = offers();
        assert_eq!(offers.len(), 325);
        for offer in offers {
            let shares = first_shares(&offer);
            let preferred = [X25519MlKem768, Secp384r1MlKem1024, Secp384r1];
            let mut expected = offer.clone();
            expected.retain(|group| preferred.contains(group));
            if expected.contains(&X25519MlKem768) {
                expected.retain(|g| *g != Secp384r1MlKem1024);
            }
            if expected.is_empty() {
                expected.push(offer[0]);
            }
            assert_eq!(shares, expected, "{offer:?}");
        }
    }
}
