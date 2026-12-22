//! The key-exchange groups: which ones exist, which ones each role uses unless
//! told otherwise, and what a [`Config`](super::Config) makes of them.
//!
//! The engines get lists that are already resolved here, for their role and
//! version. An empty list means nothing special to them.

use super::ConfigError;
use super::codec::NamedGroup as Wire;
use alloc::vec::Vec;

/// A key-exchange group of TLS 1.3 or, but for the hybrid, of TLS 1.2.
///
/// `#[non_exhaustive]`: new groups (further PQ hybrids above all) keep
/// arriving, and each one would otherwise break every downstream exhaustive
/// `match`. Match with a wildcard arm, or use [`NamedGroup::name`] /
/// [`NamedGroup::codepoint`].
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum NamedGroup {
    /// secp256r1 (NIST P-256).
    Secp256r1,
    /// secp384r1 (NIST P-384).
    Secp384r1,
    /// X25519 (RFC 7748).
    X25519,
    /// X25519MLKEM768 PQ-hybrid (RFC 10024).
    X25519MlKem768,
}

impl NamedGroup {
    /// Every group this crate implements, the ones we would rather use first.
    /// Neither role uses all of them because they are listed here: the defaults
    /// are described at
    /// [`ConfigBuilder::key_exchange_groups`](super::ConfigBuilder::key_exchange_groups).
    pub const ALL: [Self; 4] = [
        Self::X25519MlKem768,
        Self::Secp384r1,
        Self::X25519,
        Self::Secp256r1,
    ];

    /// What a client offers by default, best first.
    ///
    /// P-256 is here for TLS 1.2, where this list also limits the curves of
    /// certificates: without it a server that has only a P-256 certificate
    /// cannot be reached.
    pub(crate) const CLIENT: [Self; 4] = [
        Self::X25519MlKem768,
        Self::Secp384r1,
        Self::X25519,
        Self::Secp256r1,
    ];

    /// What a server accepts by default, best first. A server decides, so it does
    /// without P-256. Its own certificate may still have a P-256 key: that is up
    /// to the list of the client.
    pub(crate) const SERVER: [Self; 3] = [Self::X25519MlKem768, Self::Secp384r1, Self::X25519];

    /// What both ends use where both are ours.
    pub(crate) const PRIVATE: [Self; 1] = [Self::X25519MlKem768];

    /// Whether the secret rests on ML-KEM as well as on a curve.
    pub(crate) const fn is_hybrid(self) -> bool {
        match self {
            Self::X25519MlKem768 => true,
            Self::Secp384r1 | Self::X25519 | Self::Secp256r1 => false,
        }
    }

    /// Whether the secret rests on a 256-bit curve and nothing else.
    pub(crate) const fn is_256_bit_curve(self) -> bool {
        match self {
            Self::X25519 | Self::Secp256r1 => true,
            Self::X25519MlKem768 | Self::Secp384r1 => false,
        }
    }

    /// Whether a client shares a key for the group in its first hello without
    /// being told to, if it offers it at all.
    const fn shared_by_default(self) -> bool {
        match self {
            Self::X25519MlKem768 | Self::Secp384r1 => true,
            Self::X25519 | Self::Secp256r1 => false,
        }
    }

    /// Whether TLS 1.2 has the group.
    pub(crate) const fn in_tls12(self) -> bool {
        match self {
            Self::X25519MlKem768 => false,
            Self::Secp384r1 | Self::X25519 | Self::Secp256r1 => true,
        }
    }

    /// The curve that a certificate can have if this group is in the list of a
    /// TLS 1.2 client (RFC 8422 section 5.3).
    pub(crate) const fn signing_curve(self) -> Option<crate::ec::CurveId> {
        match self {
            Self::Secp256r1 => Some(crate::ec::CurveId::P256),
            Self::Secp384r1 => Some(crate::ec::CurveId::P384),
            Self::X25519 | Self::X25519MlKem768 => None,
        }
    }

    /// The IANA group name.
    pub fn name(self) -> &'static str {
        match self {
            NamedGroup::Secp256r1 => "secp256r1",
            NamedGroup::Secp384r1 => "secp384r1",
            NamedGroup::X25519 => "x25519",
            NamedGroup::X25519MlKem768 => "X25519MLKEM768",
        }
    }

    /// The group with the given IANA registry name, compared without
    /// regard to case (`X25519MLKEM768` and `x25519mlkem768` both work).
    /// `None` for a name the engines do not implement.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|g| g.name().eq_ignore_ascii_case(name))
    }

    /// The IANA "TLS Supported Groups" codepoint (`0x001d` for x25519,
    /// `0x11ec` for X25519MLKEM768, ...).
    pub fn codepoint(self) -> u16 {
        self.to_wire().0
    }

    /// The group with the given IANA codepoint, when it is one the engines
    /// implement.
    pub fn from_codepoint(codepoint: u16) -> Option<Self> {
        Self::from_wire(Wire(codepoint))
    }

    /// The group behind an internal wire codepoint, when it is one the
    /// engines implement.
    pub(crate) const fn from_wire(g: Wire) -> Option<Self> {
        match g {
            Wire::SECP256R1 => Some(NamedGroup::Secp256r1),
            Wire::SECP384R1 => Some(NamedGroup::Secp384r1),
            Wire::X25519 => Some(NamedGroup::X25519),
            Wire::X25519MLKEM768 => Some(NamedGroup::X25519MlKem768),
            _ => None,
        }
    }

    /// Convert to the internal wire codepoint.
    pub(crate) const fn to_wire(self) -> Wire {
        match self {
            NamedGroup::Secp256r1 => Wire::SECP256R1,
            NamedGroup::Secp384r1 => Wire::SECP384R1,
            NamedGroup::X25519 => Wire::X25519,
            NamedGroup::X25519MlKem768 => Wire::X25519MLKEM768,
        }
    }
}

/// The groups of a role: `configured` without repetitions, or its `default`.
pub(crate) fn resolve(
    configured: Option<&[NamedGroup]>,
    default: &[NamedGroup],
) -> Vec<NamedGroup> {
    let mut groups = Vec::with_capacity(default.len());
    for group in configured.unwrap_or(default) {
        if !groups.contains(group) {
            groups.push(*group);
        }
    }
    groups
}

/// The groups that the first ClientHello of a client offering `offer` has key
/// shares for, in the order of the offer (RFC 8446 section 4.2.8).
///
/// Unless `configured` says otherwise these are the hybrid and P-384. A server
/// may take any share it gets, so one for a standalone 256-bit curve would invite
/// it to use that curve. Only an offer with neither of the two shares its first
/// group. None at all is fine too: the server then has to ask.
pub(crate) fn first_shares(
    offer: &[NamedGroup],
    configured: Option<&[NamedGroup]>,
) -> Result<Vec<NamedGroup>, ConfigError> {
    if let Some(chosen) = configured {
        if chosen.iter().any(|group| !offer.contains(group)) {
            return Err(ConfigError::KeyShareNotOffered);
        }
        return Ok(filtered(offer, |group| chosen.contains(&group)));
    }
    let mut shares = filtered(offer, NamedGroup::shared_by_default);
    if shares.is_empty() {
        shares.extend(offer.first());
    }
    Ok(shares)
}

fn filtered(groups: &[NamedGroup], keep: impl Fn(NamedGroup) -> bool) -> Vec<NamedGroup> {
    groups.iter().copied().filter(|&g| keep(g)).collect()
}

/// As the TLS 1.3 engines take them.
pub(crate) fn wire(groups: &[NamedGroup]) -> Vec<Wire> {
    groups.iter().map(|g| g.to_wire()).collect()
}

/// Those of `groups` that TLS 1.2 has.
pub(crate) fn in_tls12(groups: &[NamedGroup]) -> Vec<NamedGroup> {
    filtered(groups, NamedGroup::in_tls12)
}

/// As the TLS 1.2 engines take them.
pub(crate) fn wire12(groups: &[NamedGroup]) -> Vec<Wire> {
    wire(&in_tls12(groups))
}

#[cfg(test)]
mod tests {
    use super::NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    use super::*;

    /// Codepoints as registered (RFC 8446 §4.2.7, RFC 10024 §7).
    #[test]
    fn codepoints_and_names_round_trip() {
        let expected = [
            (X25519MlKem768, 0x11ec, "X25519MLKEM768"),
            (Secp384r1, 0x0018, "secp384r1"),
            (X25519, 0x001d, "x25519"),
            (Secp256r1, 0x0017, "secp256r1"),
        ];
        assert_eq!(expected.map(|(g, _, _)| g), NamedGroup::ALL);
        for (g, cp, name) in expected {
            assert_eq!(g.codepoint(), cp);
            assert_eq!(NamedGroup::from_codepoint(cp), Some(g));
            assert_eq!(g.name(), name);
            assert_eq!(NamedGroup::from_name(name), Some(g));
            assert_eq!(NamedGroup::from_name(&name.to_ascii_lowercase()), Some(g));
        }
        assert_eq!(NamedGroup::from_codepoint(0x001e), None); // x448
        assert_eq!(NamedGroup::from_name("x448"), None);
    }

    #[test]
    fn each_role_has_its_own_defaults() {
        let client = resolve(None, &NamedGroup::CLIENT);
        assert_eq!(client, [X25519MlKem768, Secp384r1, X25519, Secp256r1]);
        assert_eq!(first_shares(&client, None).unwrap(), client[..2]);
        assert_eq!(
            wire12(&client),
            [Wire::SECP384R1, Wire::X25519, Wire::SECP256R1]
        );
        let server = resolve(None, &NamedGroup::SERVER);
        assert_eq!(server, [X25519MlKem768, Secp384r1, X25519]);
        assert_eq!(wire12(&server), [Wire::SECP384R1, Wire::X25519]);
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
        assert_eq!(offers.len(), 64);
        for offer in offers {
            let shares = first_shares(&offer, None).unwrap();
            let expected: &[NamedGroup] = match (
                offer.iter().position(|g| *g == X25519MlKem768),
                offer.iter().position(|g| *g == Secp384r1),
            ) {
                (Some(hybrid), Some(p384)) if hybrid < p384 => &[X25519MlKem768, Secp384r1],
                (Some(_), Some(_)) => &[Secp384r1, X25519MlKem768],
                (Some(_), None) => &[X25519MlKem768],
                (None, Some(_)) => &[Secp384r1],
                (None, None) => &offer[..1],
            };
            assert_eq!(shares, expected, "{offer:?}");
        }
    }

    #[test]
    fn chosen_shares_follow_the_order_of_the_offer() {
        let mut seen = 0;
        for offer in offers() {
            for bits in 0..1_u32 << offer.len() {
                let expected: Vec<_> = offer
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| bits >> i & 1 == 1)
                    .map(|(_, g)| *g)
                    .collect();
                // In another order and twice, which says no more.
                let mut chosen: Vec<_> = expected.iter().rev().copied().collect();
                chosen.extend(expected.first());
                assert_eq!(first_shares(&offer, Some(&chosen)).unwrap(), expected);
                seen += 1;
            }
            for missing in NamedGroup::ALL {
                if !offer.contains(&missing) {
                    assert_eq!(
                        first_shares(&offer, Some(&[offer[0], missing])),
                        Err(ConfigError::KeyShareNotOffered)
                    );
                }
            }
        }
        assert_eq!(seen, 632);
    }

    #[test]
    fn a_repeated_group_counts_once() {
        assert_eq!(
            resolve(Some(&[X25519, Secp384r1, X25519]), &NamedGroup::CLIENT),
            [X25519, Secp384r1]
        );
    }
}
