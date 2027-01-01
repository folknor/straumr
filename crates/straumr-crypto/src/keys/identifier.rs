//! Supported key codecs. Vocabulary OIDs alone confer no key support.
use super::PssRestriction;
use crate::{
    algorithm_oid as id,
    der::{self, AlgorithmIdentifier, Oid, Parameters},
    ec::CurveId,
    mldsa::ParameterSet,
};
use der::Encoded;

use super::PrivateKeyKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Codec {
    Fixed(Fixed),
    Ec,
    RsaPss,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fixed {
    Rsa,
    X25519,
    MlDsa(ParameterSet),
}

impl Codec {
    const NAMED: &'static [Self] = &[
        Self::Fixed(Fixed::Rsa),
        Self::Fixed(Fixed::X25519),
        Self::Ec,
        Self::RsaPss,
    ];
    pub(super) fn of(oid: Oid<'_>) -> Option<Self> {
        Self::NAMED
            .iter()
            .copied()
            .find(|codec| codec.oid() == oid)
            .or_else(|| ParameterSet::from_oid(oid).map(|set| Self::Fixed(Fixed::MlDsa(set))))
    }
    const fn oid(self) -> Oid<'static> {
        match self {
            Self::Fixed(Fixed::Rsa) => id::RSA_ENCRYPTION,
            Self::Fixed(Fixed::X25519) => id::ID_X25519,
            Self::Fixed(Fixed::MlDsa(set)) => set.oid(),
            Self::Ec => id::EC_PUBLIC_KEY,
            Self::RsaPss => id::ID_RSASSA_PSS,
        }
    }
    pub(super) fn private(self) -> Option<PrivateKeyKind> {
        Some(match self {
            Self::Fixed(Fixed::Rsa) => PrivateKeyKind::Rsa,
            Self::Fixed(Fixed::X25519) => PrivateKeyKind::X25519,
            Self::Fixed(Fixed::MlDsa(_)) => PrivateKeyKind::MlDsa,
            Self::Ec => PrivateKeyKind::Ecdsa,
            Self::RsaPss => return None,
        })
    }
}

impl Fixed {
    // RFC 3279 requires NULL for rsaEncryption. RFC 8410 and RFC 9881
    // require absence.
    fn needs_null(self) -> bool {
        match self {
            Self::Rsa => true,
            Self::X25519 | Self::MlDsa(_) => false,
        }
    }
    pub(super) fn check_fixed(self, algorithm: AlgorithmIdentifier<'_>) -> Result<(), der::Error> {
        if self.needs_null() {
            algorithm.null()
        } else {
            algorithm.no_parameters()
        }
    }
    pub(crate) fn fixed(self) -> Encoded {
        let parameters = if self.needs_null() {
            Parameters::Null
        } else {
            Parameters::Absent
        };
        Encoded::algorithm(Codec::Fixed(self).oid(), parameters)
    }
}

impl Codec {
    pub(crate) fn ec(curve: CurveId) -> Encoded {
        Encoded::algorithm(
            Self::Ec.oid(),
            Parameters::Encoded(&Encoded::oid(curve.named_curve_oid())),
        )
    }
    pub(super) fn pss(restriction: PssRestriction) -> Encoded {
        let parameters = match restriction {
            PssRestriction::Unrestricted => None,
            PssRestriction::Restricted(params) => Some(params.element()),
        };
        Encoded::algorithm(
            Self::RsaPss.oid(),
            parameters
                .as_ref()
                .map_or(Parameters::Absent, Parameters::Encoded),
        )
    }
}
const _: () = {
    let count = Codec::NAMED.len() + ParameterSet::ALL.len();
    const fn body(index: usize) -> &'static [u8] {
        if index < Codec::NAMED.len() {
            Codec::NAMED[index].oid().body()
        } else {
            ParameterSet::ALL[index - Codec::NAMED.len()].oid().body()
        }
    }
    let mut i = 0;
    while i < count {
        let mut j = 0;
        while j < i {
            let (a, b) = (body(i), body(j));
            if a.len() == b.len() {
                let mut k = 0;
                while k < a.len() && a[k] == b[k] {
                    k += 1;
                }
                assert!(k != a.len(), "duplicate key algorithm");
            }
            j += 1;
        }
        i += 1;
    }
};
#[cfg(test)]
#[test]
fn inventory() {
    for codec in Codec::NAMED.iter().copied().chain(
        ParameterSet::ALL
            .iter()
            .copied()
            .map(|set| Codec::Fixed(Fixed::MlDsa(set))),
    ) {
        assert_eq!(Codec::of(codec.oid()), Some(codec));
        assert_eq!(codec.private().is_none(), codec == Codec::RsaPss);
    }
    assert_eq!(Codec::of(id::ID_ED25519), None);
}

impl ParameterSet {
    /// The set named by this identifier.
    pub fn from_oid(oid: Oid<'_>) -> Option<Self> {
        Self::ALL.iter().copied().find(|set| set.oid() == oid)
    }
}
