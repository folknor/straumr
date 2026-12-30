//! The key-exchange groups: which ones exist, which ones each profile has, and which a
//! client shares keys for.
//!
//! The engines get lists for their role and version. An empty list means nothing special to them.

use super::codec::GroupCode as Wire;
use alloc::vec::Vec;

use crate::tls::crypto::kex::ecdhe::Curve;
use straumr_crypto::ec::CurveId;

/// Local exchange, including the component order of RFC 10024.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exchange {
    Classical(Curve),
    Kem768ThenX,
    P384ThenKem1024,
}

// Local rows are in preference order. P-521 is peer certificate vocabulary only.
macro_rules! group_rows {
    ($apply:ident) => {
        $apply! {
            X25519MlKem768 X25519MLKEM768 0x11ec "X25519MLKEM768"
                (Exchange::Kem768ThenX) (None),
            Secp384r1MlKem1024 SECP384R1MLKEM1024 0x11ed "SecP384r1MLKEM1024"
                (Exchange::P384ThenKem1024) (None),
            Secp384r1 SECP384R1 0x0018 "secp384r1"
                (Exchange::Classical(Curve::Nist(CurveId::P384))) (Some(CurveId::P384)),
            X25519 X25519 0x001d "x25519"
                (Exchange::Classical(Curve::X25519)) (None),
            Secp256r1 SECP256R1 0x0017 "secp256r1"
                (Exchange::Classical(Curve::Nist(CurveId::P256))) (Some(CurveId::P256));
            SECP521R1 0x0019 P521
        }
    };
}
pub(crate) use group_rows;

macro_rules! groups {
    ($($id:ident $wire:ident $code:literal $name:literal ($exchange:expr) ($sign:expr)),+;
        $peer:ident $number:literal $curve:ident) => {
        /// A key exchange group for TLS 1.3. The classical groups also support TLS 1.2.
        #[derive(Copy, Clone, PartialEq, Eq, Debug)]
        #[non_exhaustive]
        pub enum NamedGroup {
            $(#[doc = $name]
            $id,)+
        }

        impl NamedGroup {
            /// All implemented exchanges in preference order. Role defaults are separate.
            pub const ALL: [Self; [$(Self::$id),+].len()] = [$(Self::$id),+];

            /// The IANA group name.
            pub const fn name(self) -> &'static str {
                match self { $(Self::$id => $name,)+ }
            }

            pub(crate) const fn exchange(self) -> Exchange {
                match self { $(Self::$id => $exchange,)+ }
            }

            pub(crate) const fn signing_curve(self) -> Option<CurveId> {
                match self { $(Self::$id => $sign,)+ }
            }

            pub(crate) const fn to_wire(self) -> Wire {
                match self { $(Self::$id => Wire::$wire,)+ }
            }

            pub(crate) const fn from_wire(group: Wire) -> Option<Self> {
                Self::from_codepoint(group.codepoint())
            }

            /// The locally implemented group with this code point.
            #[deny(unreachable_patterns)]
            pub const fn from_codepoint(code: u16) -> Option<Self> {
                match code {
                    $($code => Some(Self::$id),)+
                    $number => None,
                    _ => None,
                }
            }
        }

        pub(crate) fn signing_curve(group: Wire) -> Option<CurveId> {
            if group == Wire::$peer {
                Some(CurveId::$curve)
            } else {
                NamedGroup::from_wire(group).and_then(NamedGroup::signing_curve)
            }
        }
    };
}
group_rows!(groups);

/// Each private policy starts with exactly one hybrid. Narrowing a policy
/// cannot switch to the other one or permit a fallback.
///
/// ML-KEM-1024 alone, as draft-becker-cnsa2-tls-profile has it, is not here: a private
/// connection does not rest on ML-KEM alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateExchange {
    /// For a peer that does not have the other, and for the least work. If a 256-bit curve
    /// gives no protection any more, the secret rests on ML-KEM-768 alone.
    X25519MlKem768,
    /// The default. Its curve is P-384, which the private profile trusts for signatures too. Even
    /// if 256-bit curves give no protection any more, both halves still count.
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

impl core::fmt::Display for NamedGroup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}
impl NamedGroup {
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

    /// What a server accepts by default, best first. It does without P-256 on purpose, in
    /// both versions, although RFC 9846 section 9.1 requires it in TLS 1.3 where no profile says
    /// otherwise. X25519 alone is no stronger if 256-bit curves are in doubt. But of those there is
    /// to be no more than peers need, and we know of no client in use that could agree on
    /// P-256 alone. If one turns up, P-256 can come last in TLS 1.3. In TLS 1.2 that
    /// is worse, since there the signature of the server does not cover the client's list. Its own
    /// certificate may still have a P-256 key: that is up to the list of the client.
    pub(crate) const SERVER: [Self; 3] = [Self::X25519MlKem768, Self::Secp384r1, Self::X25519];

    /// Whether the secret rests on ML-KEM as well as on a curve.
    pub(crate) const fn is_hybrid(self) -> bool {
        !matches!(self.exchange(), Exchange::Classical(_))
    }

    /// Whether the secret rests on a 256-bit curve and nothing else.
    pub(crate) const fn is_256_bit_curve(self) -> bool {
        match self {
            Self::X25519 | Self::Secp256r1 => true,
            Self::X25519MlKem768 | Self::Secp384r1MlKem1024 | Self::Secp384r1 => false,
        }
    }

    /// Whether a client shares a key for the group in its first hello without
    /// being told to, if it offers it at all.
    const fn shared_by_default(self) -> bool {
        !self.is_256_bit_curve()
    }

    /// Whether TLS 1.2 has the group.
    pub(crate) const fn tls12(self) -> Option<Group12> {
        match self.exchange() {
            Exchange::Classical(curve) => Some(Group12(self, curve)),
            Exchange::Kem768ThenX | Exchange::P384ThenKem1024 => None,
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
        self.to_wire().codepoint()
    }
}

/// The groups that the first ClientHello of a client offering `offer` has key
/// shares for by default, in the order of the offer (RFC 8446 section 4.2.8). A policy can
/// leave some of them out.
///
/// These are the hybrids and P-384. A server
/// may take any share it gets, so one for a standalone 256-bit curve would invite
/// it to use that curve. Only an offer without any of them shares its first
/// group.
pub(crate) fn first_shares(offer: &[NamedGroup]) -> Vec<NamedGroup> {
    let mut shares = filtered(offer, NamedGroup::shared_by_default);
    if shares.is_empty() {
        shares.extend(offer.first());
    }
    shares
}

fn filtered(groups: &[NamedGroup], keep: impl Fn(NamedGroup) -> bool) -> Vec<NamedGroup> {
    groups.iter().copied().filter(|&g| keep(g)).collect()
}

/// Only classical groups have a TLS 1.2 key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Group12(NamedGroup, Curve);

impl Group12 {
    pub(crate) fn name(self) -> NamedGroup {
        self.0
    }
    pub(crate) fn curve(self) -> Curve {
        self.1
    }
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
    use super::NamedGroup::{Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519, X25519MlKem768};
    use super::*;

    /// Codepoints as registered (RFC 8446 §4.2.7, RFC 10024 §7).
    #[test]
    fn codepoints_and_names_round_trip() {
        let expected = [
            (X25519MlKem768, 0x11ec, "X25519MLKEM768"),
            (Secp384r1MlKem1024, 0x11ed, "SecP384r1MLKEM1024"),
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
        let client = NamedGroup::CLIENT;
        assert_eq!(client, [X25519MlKem768, Secp384r1, X25519, Secp256r1]);
        assert_eq!(first_shares(&client), client[..2]);
        assert_eq!(in_tls12(&client), [Secp384r1, X25519, Secp256r1]);
        let server = NamedGroup::SERVER;
        assert_eq!(server, [X25519MlKem768, Secp384r1, X25519]);
        assert_eq!(in_tls12(&server), [Secp384r1, X25519]);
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
            if expected.is_empty() {
                expected.push(offer[0]);
            }
            assert_eq!(shares, expected, "{offer:?}");
        }
    }
}
