//! The key-exchange groups: which ones exist, what each is made of, and their numbers. Which of
//! them each role has is for [`policy`](super::policy) to say.

use crate::tls::codec::GroupCode as Wire;
use straumr_crypto::ec::CurveId;

/// What an exchange, or the classical half of a hybrid, is done over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Curve {
    X25519,
    Nist(CurveId),
}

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

impl core::fmt::Display for NamedGroup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}
impl NamedGroup {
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
}
