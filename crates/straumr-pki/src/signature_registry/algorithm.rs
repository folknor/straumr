//! Stable configuration names for an algorithm and its TLS key constraint.
use straumr_crypto::{
    der::Oid,
    ec::CurveId,
    hash::HashId,
    keys::{AnyPublicKey, PssRestriction},
    mldsa::ParameterSet,
    rsa::PssParams,
    signature::{Fitting, SignatureAlgorithm as A},
};
/// As what a key is certified that makes an RSASSA-PSS signature. TLS has a scheme for each
/// (RFC 8446 §4.2.3). The signatures are the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum RsaForm {
    /// `rsaEncryption`.
    RsaEncryption,
    /// `id-RSASSA-PSS`.
    RsassaPss,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum Binding {
    Any,
    Curve(CurveId),
    Rsa(RsaForm),
}

/// A configuration spelling outside [`AlgorithmId::ALL`]. No input is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownAlgorithm;

impl core::fmt::Display for UnknownAlgorithm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unknown signature algorithm, expected one of ")?;
        for (index, id) in AlgorithmId::ALL.iter().enumerate() {
            if index != 0 {
                f.write_str(", ")?;
            }
            f.write_str(id.as_str())?;
        }
        Ok(())
    }
}

impl core::error::Error for UnknownAlgorithm
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for UnknownAlgorithm {}

macro_rules! registry {
    ($($entry:ident = $name:literal, $row:expr;)+) => {
        /// Closed identity of a supported signature algorithm.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum AlgorithmId {
            $(#[doc = $name] $entry,)+
        }

        // An unreachable pattern would be a second row for the same spelling or kind.
        #[deny(unreachable_patterns)]
        impl AlgorithmId {
            /// Every supported signature algorithm.
            pub const ALL: &'static [Self] = &[$(Self::$entry,)+];

            /// The stable configuration spelling.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$entry => $name,)+ }
            }

            #[doc(hidden)]
            pub const fn row(self) -> (A,Binding) {
                use {CurveId::*,HashId::*,ParameterSet::*,RsaForm::*,Binding::*};
                match self { $(Self::$entry => $row,)+ }
            }
        }

        #[deny(unreachable_patterns)]
        impl core::str::FromStr for AlgorithmId {
            type Err = UnknownAlgorithm;
            fn from_str(name: &str) -> Result<Self, Self::Err> {
                match name { $($name => Ok(Self::$entry),)+ _ => Err(UnknownAlgorithm) }
            }
        }
    }
}

registry! {
    // Legacy SHA-1 / RSA - opt-in only.
    Pkcs1Sha1 = "rsa-pkcs1-sha1", (A::Pkcs1Sha1, Any);
    Pkcs1Sha256 = "rsa-pkcs1-sha256", (A::RsaPkcs1(Sha256), Any);
    Pkcs1Sha384 = "rsa-pkcs1-sha384", (A::RsaPkcs1(Sha384), Any);
    Pkcs1Sha512 = "rsa-pkcs1-sha512", (A::RsaPkcs1(Sha512), Any);
    PssRsaeSha256 = "rsa-pss-rsae-sha256", (A::rsa_pss(Sha256), Rsa(RsaEncryption));
    PssRsaeSha384 = "rsa-pss-rsae-sha384", (A::rsa_pss(Sha384), Rsa(RsaEncryption));
    PssRsaeSha512 = "rsa-pss-rsae-sha512", (A::rsa_pss(Sha512), Rsa(RsaEncryption));
    PssPssSha256 = "rsa-pss-pss-sha256", (A::rsa_pss(Sha256), Rsa(RsassaPss));
    PssPssSha384 = "rsa-pss-pss-sha384", (A::rsa_pss(Sha384), Rsa(RsassaPss));
    PssPssSha512 = "rsa-pss-pss-sha512", (A::rsa_pss(Sha512), Rsa(RsassaPss));
    // Not on `modern()`; explicit opt-in.
    PssShake128 = "rsa-pss-shake128", (A::PssShake128, Any);
    PssShake256 = "rsa-pss-shake256", (A::PssShake256, Any);
    EcdsaSha256AnyCurve = "ecdsa-with-sha256", (A::Ecdsa(Sha256), Any);
    EcdsaSha384AnyCurve = "ecdsa-with-sha384", (A::Ecdsa(Sha384), Any);
    EcdsaSha512AnyCurve = "ecdsa-with-sha512", (A::Ecdsa(Sha512), Any);
    EcdsaP256Sha256 = "ecdsa-secp256r1-sha256", (A::Ecdsa(Sha256), Curve(P256));
    EcdsaP384Sha384 = "ecdsa-secp384r1-sha384", (A::Ecdsa(Sha384), Curve(P384));
    EcdsaP521Sha512 = "ecdsa-secp521r1-sha512", (A::Ecdsa(Sha512), Curve(P521));
    // These have no scheme in TLS 1.3.
    EcdsaP256Sha384 = "ecdsa-secp256r1-sha384", (A::Ecdsa(Sha384), Curve(P256));
    EcdsaP256Sha512 = "ecdsa-secp256r1-sha512", (A::Ecdsa(Sha512), Curve(P256));
    EcdsaP384Sha256 = "ecdsa-secp384r1-sha256", (A::Ecdsa(Sha256), Curve(P384));
    EcdsaP384Sha512 = "ecdsa-secp384r1-sha512", (A::Ecdsa(Sha512), Curve(P384));
    EcdsaP521Sha256 = "ecdsa-secp521r1-sha256", (A::Ecdsa(Sha256), Curve(P521));
    EcdsaP521Sha384 = "ecdsa-secp521r1-sha384", (A::Ecdsa(Sha384), Curve(P521));
    MlDsa44 = "ml-dsa-44", (A::MlDsa(MlDsa44), Any);
    MlDsa65 = "ml-dsa-65", (A::MlDsa(MlDsa65), Any);
    MlDsa87 = "ml-dsa-87", (A::MlDsa(MlDsa87), Any);
}

impl core::fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AlgorithmId {
    /// The default profile for this name. Certificates supply their own PSS parameters.
    pub const fn algorithm(self) -> A {
        self.row().0
    }

    /// OID for a name specified by an OID alone.
    pub const fn x509_oid(self) -> Option<Oid<'static>> {
        match self.row() {
            (_, Binding::Any) => Some(self.algorithm().oid()),
            (_, Binding::Curve(_) | Binding::Rsa(_)) => None,
        }
    }

    #[doc(hidden)]
    pub const fn curve(self) -> Option<CurveId> {
        if let Binding::Curve(c) = self.row().1 {
            Some(c)
        } else {
            None
        }
    }

    pub(super) fn is_rsa(self) -> bool {
        match self.algorithm() {
            A::Ecdsa(_) | A::MlDsa(_) => false,
            A::Pss(_) | A::RsaPkcs1(_) | A::Pkcs1Sha1 | A::PssShake128 | A::PssShake256 => true,
        }
    }

    #[doc(hidden)]
    pub fn concrete(self) -> Option<Self> {
        (!matches!(self.row(), (A::Ecdsa(_), Binding::Any))).then_some(self)
    }

    pub(super) fn for_proof(self) -> bool {
        !matches!(
            self.algorithm(),
            A::Pkcs1Sha1 | A::PssShake128 | A::PssShake256
        )
    }

    fn includes(self, id: Self) -> bool {
        self == id || (self.concrete().is_none() && self.algorithm() == id.algorithm())
    }

    /// The concrete policy name for a fitted pair. Chain permissions cover
    /// any mask and exact salt accepted by the key for the named digest.
    #[doc(hidden)]
    pub fn fitted(pair: Fitting<&AnyPublicKey>) -> Option<Self> {
        let row = match pair.algorithm() {
            A::Pss(params) => {
                let form = if matches!(pair.key(), AnyPublicKey::RsaPss(..)) {
                    RsaForm::RsassaPss
                } else {
                    RsaForm::RsaEncryption
                };
                (A::rsa_pss(params.hash()), Binding::Rsa(form))
            }
            A::Ecdsa(hash) => {
                let AnyPublicKey::Ecdsa(k) = pair.key() else {
                    return None;
                };
                (A::Ecdsa(hash), Binding::Curve(k.curve()))
            }
            a @ (A::RsaPkcs1(_) | A::Pkcs1Sha1 | A::MlDsa(_) | A::PssShake128 | A::PssShake256) => {
                (a, Binding::Any)
            }
        };
        Self::ALL.iter().copied().find(|id| id.row() == row)
    }

    /// Local RSA material has no certification form. Both names are
    /// possible until a leaf binds one. All other bindings still apply.
    #[doc(hidden)]
    pub fn accepts_local(self, pair: Fitting<&AnyPublicKey>) -> bool {
        if matches!(self.row().1, Binding::Rsa(_)) {
            pair.algorithm() == self.algorithm()
        } else {
            Self::fitted(pair).is_some_and(|id| self.includes(id))
        }
    }

    /// Fit the fixed profile and require the curve or certification form of this name.
    pub fn with_key(self, key: &AnyPublicKey) -> Option<Fitting<&AnyPublicKey>> {
        self.bind(self.algorithm(), key)
    }

    fn bind(self, algorithm: A, key: &AnyPublicKey) -> Option<Fitting<&AnyPublicKey>> {
        let pair = algorithm.with_key(key).ok()?;
        self.includes(Self::fitted(pair)?).then_some(pair)
    }

    /// For admission without a signature, try a witness with the shortest
    /// permitted salt. Actual chain signatures always use their exact parameters.
    pub(super) fn candidate(
        self,
        usage: super::Use,
        key: &AnyPublicKey,
    ) -> Option<Fitting<&AnyPublicKey>> {
        let mut algorithm = self.algorithm();
        if let (super::Use::Chain, A::Pss(p)) = (usage, algorithm) {
            let params = if let AnyPublicKey::RsaPss(_, PssRestriction::Restricted(r)) = key {
                PssParams::new(
                    straumr_crypto::rsa::PssDigests {
                        message: p.hash(),
                        mask: r.mgf1_hash(),
                    },
                    u32::try_from(r.salt_len()).ok()?,
                )
            } else {
                PssParams::new(
                    straumr_crypto::rsa::PssDigests {
                        message: p.hash(),
                        mask: p.hash(),
                    },
                    0,
                )
            };
            algorithm = A::Pss(params);
        }
        self.bind(algorithm, key)
    }
}

#[doc(hidden)]
pub fn operations(id: AlgorithmId) -> impl Iterator<Item = AlgorithmId> {
    AlgorithmId::ALL
        .iter()
        .filter_map(|a| a.concrete())
        .filter(move |&a| id.includes(a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Independent check of the binding, spelling and uniqueness of every policy row.
    #[test]
    fn every_name_stands_for_what_it_says() {
        use AlgorithmId as Id;
        use Binding::*;

        let (sha256, sha384, sha512) = (HashId::Sha256, HashId::Sha384, HashId::Sha512);
        let (p256, p384, p521) = (CurveId::P256, CurveId::P384, CurveId::P521);
        let (rsae, pss) = (RsaForm::RsaEncryption, RsaForm::RsassaPss);
        let sets = [
            ParameterSet::MlDsa44,
            ParameterSet::MlDsa65,
            ParameterSet::MlDsa87,
        ];
        let expected = [
            (Id::Pkcs1Sha1, "rsa-pkcs1-sha1", (A::Pkcs1Sha1, Any)),
            (
                Id::Pkcs1Sha256,
                "rsa-pkcs1-sha256",
                (A::RsaPkcs1(sha256), Any),
            ),
            (
                Id::Pkcs1Sha384,
                "rsa-pkcs1-sha384",
                (A::RsaPkcs1(sha384), Any),
            ),
            (
                Id::Pkcs1Sha512,
                "rsa-pkcs1-sha512",
                (A::RsaPkcs1(sha512), Any),
            ),
            (
                Id::PssRsaeSha256,
                "rsa-pss-rsae-sha256",
                (A::rsa_pss(sha256), Rsa(rsae)),
            ),
            (
                Id::PssRsaeSha384,
                "rsa-pss-rsae-sha384",
                (A::rsa_pss(sha384), Rsa(rsae)),
            ),
            (
                Id::PssRsaeSha512,
                "rsa-pss-rsae-sha512",
                (A::rsa_pss(sha512), Rsa(rsae)),
            ),
            (
                Id::PssPssSha256,
                "rsa-pss-pss-sha256",
                (A::rsa_pss(sha256), Rsa(pss)),
            ),
            (
                Id::PssPssSha384,
                "rsa-pss-pss-sha384",
                (A::rsa_pss(sha384), Rsa(pss)),
            ),
            (
                Id::PssPssSha512,
                "rsa-pss-pss-sha512",
                (A::rsa_pss(sha512), Rsa(pss)),
            ),
            (Id::PssShake128, "rsa-pss-shake128", (A::PssShake128, Any)),
            (Id::PssShake256, "rsa-pss-shake256", (A::PssShake256, Any)),
            (
                Id::EcdsaSha256AnyCurve,
                "ecdsa-with-sha256",
                (A::Ecdsa(sha256), Any),
            ),
            (
                Id::EcdsaSha384AnyCurve,
                "ecdsa-with-sha384",
                (A::Ecdsa(sha384), Any),
            ),
            (
                Id::EcdsaSha512AnyCurve,
                "ecdsa-with-sha512",
                (A::Ecdsa(sha512), Any),
            ),
            (
                Id::EcdsaP256Sha256,
                "ecdsa-secp256r1-sha256",
                (A::Ecdsa(sha256), Curve(p256)),
            ),
            (
                Id::EcdsaP256Sha384,
                "ecdsa-secp256r1-sha384",
                (A::Ecdsa(sha384), Curve(p256)),
            ),
            (
                Id::EcdsaP256Sha512,
                "ecdsa-secp256r1-sha512",
                (A::Ecdsa(sha512), Curve(p256)),
            ),
            (
                Id::EcdsaP384Sha256,
                "ecdsa-secp384r1-sha256",
                (A::Ecdsa(sha256), Curve(p384)),
            ),
            (
                Id::EcdsaP384Sha384,
                "ecdsa-secp384r1-sha384",
                (A::Ecdsa(sha384), Curve(p384)),
            ),
            (
                Id::EcdsaP384Sha512,
                "ecdsa-secp384r1-sha512",
                (A::Ecdsa(sha512), Curve(p384)),
            ),
            (
                Id::EcdsaP521Sha256,
                "ecdsa-secp521r1-sha256",
                (A::Ecdsa(sha256), Curve(p521)),
            ),
            (
                Id::EcdsaP521Sha384,
                "ecdsa-secp521r1-sha384",
                (A::Ecdsa(sha384), Curve(p521)),
            ),
            (
                Id::EcdsaP521Sha512,
                "ecdsa-secp521r1-sha512",
                (A::Ecdsa(sha512), Curve(p521)),
            ),
            (Id::MlDsa44, "ml-dsa-44", (A::MlDsa(sets[0]), Any)),
            (Id::MlDsa65, "ml-dsa-65", (A::MlDsa(sets[1]), Any)),
            (Id::MlDsa87, "ml-dsa-87", (A::MlDsa(sets[2]), Any)),
        ];
        for (id, name, kind) in expected {
            assert_eq!(id.as_str(), name);
            assert_eq!(name.parse(), Ok(id));
            assert_eq!(id.row(), kind, "{name}");
            assert_eq!(
                Id::ALL.iter().filter(|other| other.row() == kind).count(),
                1
            );
        }
        let mut named = expected.map(|(id, ..)| id).to_vec();
        named.sort_unstable();
        named.dedup();
        assert_eq!(named.len(), expected.len());
        let mut all = AlgorithmId::ALL.to_vec();
        all.sort_unstable();
        assert_eq!(all, named);
    }

    #[test]
    fn an_algorithm_for_any_curve_is_one_operation_for_each() {
        let of = |id| operations(id).collect::<Vec<_>>();
        for hash in [HashId::Sha256, HashId::Sha384, HashId::Sha512] {
            let id = AlgorithmId::ALL
                .iter()
                .find(|id| id.row() == (A::Ecdsa(hash), Binding::Any))
                .unwrap();
            let curves: Vec<_> = of(*id)
                .into_iter()
                .map(|op| {
                    assert_eq!(op.algorithm(), A::Ecdsa(hash));
                    op.curve().unwrap()
                })
                .collect();
            assert_eq!(curves.len(), CurveId::ALL.len());
            assert!(CurveId::ALL.iter().all(|curve| curves.contains(curve)));
        }
        let itself = AlgorithmId::PssPssSha384;
        assert_eq!(of(itself), [itself]);
    }
}
