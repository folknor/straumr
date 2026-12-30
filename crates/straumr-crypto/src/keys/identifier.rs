//! Supported key codecs. Vocabulary OIDs alone confer no key support.
use super::PssRestriction;
use crate::{
    algorithm_oid as id,
    der::{self, AlgorithmIdentifier, Oid, Parameters},
    ec::CurveId,
    mldsa::ParameterSet,
};
use alloc::vec::Vec;

// Each row binds the identifier to its parameter grammar and its private
// family. A public-only algorithm has no private projection.
use super::PrivateKeyKind;
macro_rules! codecs {
    ($($kind:ident $oid:ident $rule:ident $private:expr;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Codec { $($kind,)+ MlDsa(ParameterSet) }

        impl Codec {
            const FIXED: &'static [Self] = &[$(Self::$kind,)+];

            pub(super) fn of(oid: Oid<'_>) -> Option<Self> {
                Self::FIXED.iter().copied().find(|codec| codec.oid() == oid)
                    .or_else(|| ParameterSet::from_oid(oid).map(Self::MlDsa))
            }
            const fn oid(self) -> Oid<'static> {
                match self { $(Self::$kind => id::$oid,)+ Self::MlDsa(set) => set.oid() }
            }
            fn rule(self) -> Rule {
                match self { $(Self::$kind => Rule::$rule,)+ Self::MlDsa(_) => Rule::Absent }
            }
            pub(super) fn private(self) -> Option<PrivateKeyKind> {
                match self { $(Self::$kind => $private,)+ Self::MlDsa(_) => Some(PrivateKeyKind::MlDsa) }
            }
        }
    };
}
enum Rule {
    Null,
    Absent,
    Curve,
    Restriction,
}
codecs! {
 Rsa RSA_ENCRYPTION Null Some(PrivateKeyKind::Rsa);
 RsaPss ID_RSASSA_PSS Restriction None;
 Ec EC_PUBLIC_KEY Curve Some(PrivateKeyKind::Ecdsa);
 X25519 ID_X25519 Absent Some(PrivateKeyKind::X25519);
}
impl Codec {
    // RFC 3279 requires NULL for rsaEncryption. RFC 8410 and RFC 9881
    // require absence. EC and PSS have their own typed parameter codecs.
    pub(super) fn check_fixed(self, algorithm: AlgorithmIdentifier<'_>) -> Result<(), der::Error> {
        match self.rule() {
            Rule::Null => algorithm.null(),
            Rule::Absent => algorithm.no_parameters(),
            Rule::Curve | Rule::Restriction => Ok(()),
        }
    }
    pub(crate) fn fixed(self) -> Vec<u8> {
        let parameters = match self.rule() {
            Rule::Null => Parameters::Null,
            Rule::Absent => Parameters::Absent,
            Rule::Curve | Rule::Restriction => unreachable!("variable parameters"),
        };
        der::algorithm_identifier(self.oid(), parameters)
    }
    pub(crate) fn ec(curve: CurveId) -> Vec<u8> {
        der::algorithm_identifier(
            Self::Ec.oid(),
            Parameters::element(&curve.to_ec_parameters_der()).expect("curve OID"),
        )
    }
    pub(super) fn pss(restriction: PssRestriction) -> Vec<u8> {
        let parameters = match restriction {
            PssRestriction::Unrestricted => None,
            PssRestriction::Restricted(params) => Some(params.encode()),
        };
        der::algorithm_identifier(
            Self::RsaPss.oid(),
            parameters.as_deref().map_or(Parameters::Absent, |p| {
                Parameters::element(p).expect("encoded PSS parameters")
            }),
        )
    }
}
const _: () = {
    let count = Codec::FIXED.len() + ParameterSet::ALL.len();
    const fn body(index: usize) -> &'static [u8] {
        if index < Codec::FIXED.len() {
            Codec::FIXED[index].oid().body()
        } else {
            ParameterSet::ALL[index - Codec::FIXED.len()].oid().body()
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
    for codec in Codec::FIXED
        .iter()
        .copied()
        .chain(ParameterSet::ALL.iter().copied().map(Codec::MlDsa))
    {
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
