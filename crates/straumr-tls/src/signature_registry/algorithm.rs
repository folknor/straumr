//! What the signature algorithms are: a closed list of names, and what each one stands for.
//!
//! A row of `registry!` has the name, its spelling and its [`Kind`]. Everything else about an
//! algorithm follows from the kind. The macro makes a match over the names and, from the same
//! tokens, one over all kinds that there can be. So the compiler asks for the row of a new
//! digest, curve or parameter set, and for an answer wherever a new kind matters.

use super::{ec, mldsa, rsa};
use crate::x509::{Error, SignatureParams};
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::Oid;
use straumr_crypto::ec::CurveId;
use straumr_crypto::hash::{HashId, Sha1, Shake128, Shake256};
use straumr_crypto::keys::{AnyPublicKey, PssParams, PssRestriction};
use straumr_crypto::mldsa::ParameterSet;
use straumr_crypto::with_digest;

/// As what a key is certified that makes an RSASSA-PSS signature. TLS has a scheme for each
/// (RFC 8446 §4.2.3). The signatures are the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RsaForm {
    /// `rsaEncryption`.
    RsaEncryption,
    /// `id-RSASSA-PSS`.
    RsassaPss,
}

/// One way to sign, down to the curve, and what a policy permits or not. It says nothing of
/// whether a key fits, which [`operation`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    /// RSASSA-PKCS1-v1_5 with SHA-1, for interoperability by an explicit permission only.
    Pkcs1Sha1,
    /// RSASSA-PKCS1-v1_5.
    Pkcs1(HashId),
    /// RSASSA-PSS over this digest of the message. In TLS the mask is MGF1 with the same digest
    /// and the salt as long as it. A certificate states its own.
    Pss(RsaForm, HashId),
    /// RSASSA-PSS with SHAKE128 as digest and mask (RFC 8702 §3.1).
    PssShake128,
    /// RSASSA-PSS with SHAKE256 as digest and mask (RFC 8702 §3.1).
    PssShake256,
    /// ECDSA by a key on this curve.
    Ecdsa(CurveId, HashId),
    /// Pure ML-DSA.
    MlDsa(ParameterSet),
}

/// What an [`AlgorithmId`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    One(Operation),
    /// ECDSA over this digest, by a key on whichever curve. So do the identifiers of X.509
    /// and the schemes of TLS 1.2 name it.
    EcdsaAnyCurve(HashId),
}

impl Kind {
    /// The one operation that this is, unless the curve is open.
    pub(crate) const fn one(self) -> Option<Operation> {
        match self {
            Self::One(operation) => Some(operation),
            Self::EcdsaAnyCurve(_) => None,
        }
    }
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

impl core::error::Error for UnknownAlgorithm {}

macro_rules! registry {
    ($($entry:ident = $name:literal, $kind:ident($($what:tt)+);)+) => {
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

            /// What this names.
            pub(crate) const fn kind(self) -> Kind {
                use {CurveId::*, HashId::*, Operation::*, ParameterSet::*, RsaForm::*};
                match self { $(Self::$entry => Kind::$kind($($what)+),)+ }
            }

            /// The name of `kind`.
            const fn of(kind: Kind) -> Self {
                use {CurveId::*, HashId::*, Operation::*, ParameterSet::*, RsaForm::*};
                match kind { $(Kind::$kind($($what)+) => Self::$entry,)+ }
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
    Pkcs1Sha1 = "rsa-pkcs1-sha1", One(Pkcs1Sha1);
    Pkcs1Sha256 = "rsa-pkcs1-sha256", One(Pkcs1(Sha256));
    Pkcs1Sha384 = "rsa-pkcs1-sha384", One(Pkcs1(Sha384));
    Pkcs1Sha512 = "rsa-pkcs1-sha512", One(Pkcs1(Sha512));
    PssRsaeSha256 = "rsa-pss-rsae-sha256", One(Pss(RsaEncryption, Sha256));
    PssRsaeSha384 = "rsa-pss-rsae-sha384", One(Pss(RsaEncryption, Sha384));
    PssRsaeSha512 = "rsa-pss-rsae-sha512", One(Pss(RsaEncryption, Sha512));
    PssPssSha256 = "rsa-pss-pss-sha256", One(Pss(RsassaPss, Sha256));
    PssPssSha384 = "rsa-pss-pss-sha384", One(Pss(RsassaPss, Sha384));
    PssPssSha512 = "rsa-pss-pss-sha512", One(Pss(RsassaPss, Sha512));
    // Not on `modern()`; explicit opt-in.
    PssShake128 = "rsa-pss-shake128", One(PssShake128);
    PssShake256 = "rsa-pss-shake256", One(PssShake256);
    EcdsaSha256AnyCurve = "ecdsa-with-sha256", EcdsaAnyCurve(Sha256);
    EcdsaSha384AnyCurve = "ecdsa-with-sha384", EcdsaAnyCurve(Sha384);
    EcdsaSha512AnyCurve = "ecdsa-with-sha512", EcdsaAnyCurve(Sha512);
    EcdsaP256Sha256 = "ecdsa-secp256r1-sha256", One(Ecdsa(P256, Sha256));
    EcdsaP384Sha384 = "ecdsa-secp384r1-sha384", One(Ecdsa(P384, Sha384));
    EcdsaP521Sha512 = "ecdsa-secp521r1-sha512", One(Ecdsa(P521, Sha512));
    // These have no scheme in TLS 1.3.
    EcdsaP256Sha384 = "ecdsa-secp256r1-sha384", One(Ecdsa(P256, Sha384));
    EcdsaP256Sha512 = "ecdsa-secp256r1-sha512", One(Ecdsa(P256, Sha512));
    EcdsaP384Sha256 = "ecdsa-secp384r1-sha256", One(Ecdsa(P384, Sha256));
    EcdsaP384Sha512 = "ecdsa-secp384r1-sha512", One(Ecdsa(P384, Sha512));
    EcdsaP521Sha256 = "ecdsa-secp521r1-sha256", One(Ecdsa(P521, Sha256));
    EcdsaP521Sha384 = "ecdsa-secp521r1-sha384", One(Ecdsa(P521, Sha384));
    MlDsa44 = "ml-dsa-44", One(MlDsa(MlDsa44));
    MlDsa65 = "ml-dsa-65", One(MlDsa(MlDsa65));
    MlDsa87 = "ml-dsa-87", One(MlDsa(MlDsa87));
}

impl core::fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `shaNNNWithRSAEncryption`.
pub(crate) const fn pkcs1_oid(hash: HashId) -> Oid<'static> {
    match hash {
        HashId::Sha256 => algorithm_oid::SHA256_WITH_RSA,
        HashId::Sha384 => algorithm_oid::SHA384_WITH_RSA,
        HashId::Sha512 => algorithm_oid::SHA512_WITH_RSA,
    }
}

/// `ecdsa-with-SHANNN`.
pub(crate) const fn ecdsa_oid(hash: HashId) -> Oid<'static> {
    match hash {
        HashId::Sha256 => algorithm_oid::ECDSA_WITH_SHA256,
        HashId::Sha384 => algorithm_oid::ECDSA_WITH_SHA384,
        HashId::Sha512 => algorithm_oid::ECDSA_WITH_SHA512,
    }
}

impl AlgorithmId {
    /// The OID of an X.509 `AlgorithmIdentifier` that names this algorithm by itself.
    ///
    /// ECDSA on one curve has none, since the identifiers of X.509 leave the curve to the key.
    /// Neither has RSASSA-PSS with SHA-2: `id-RSASSA-PSS` names no digest, and
    /// [`resolve`](super::resolve()) finds the algorithm in its parameters.
    pub const fn x509_oid(self) -> Option<Oid<'static>> {
        match self.kind() {
            Kind::EcdsaAnyCurve(hash) => Some(ecdsa_oid(hash)),
            Kind::One(operation) => match operation {
                Operation::Pkcs1Sha1 => Some(algorithm_oid::SHA1_WITH_RSA),
                Operation::Pkcs1(hash) => Some(pkcs1_oid(hash)),
                Operation::PssShake128 => Some(algorithm_oid::ID_RSASSA_PSS_SHAKE128),
                Operation::PssShake256 => Some(algorithm_oid::ID_RSASSA_PSS_SHAKE256),
                Operation::MlDsa(set) => Some(set.oid()),
                Operation::Pss(..) | Operation::Ecdsa(..) => None,
            },
        }
    }

    /// Verifies `signature` over `message` under `key`, with the default parameters of the
    /// algorithm - for RSASSA-PSS with SHA-2 the TLS 1.3 profile (MGF1 over the same digest,
    /// salt as long as the digest). A key of another type, a different ML-DSA set or ECDSA
    /// curve, or an `id-RSASSA-PSS` key whose restriction does not permit it is
    /// [`Error::UnsupportedAlgorithm`].
    ///
    /// The `PssPss*` algorithms also take an `rsaEncryption` key here, since the arithmetic is
    /// the same. That TLS does not allow it is for
    /// [`SignaturePolicy::permits`](super::SignaturePolicy::permits), and so is the size of the
    /// key.
    pub fn verify(self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let operation = match self.kind() {
            Kind::EcdsaAnyCurve(hash) => return ec::verify(None, hash, key, message, signature),
            Kind::One(operation) => operation,
        };
        match operation {
            Operation::Pkcs1Sha1 => rsa::verify_pkcs1::<Sha1>(key, message, signature),
            Operation::Pkcs1(hash) => {
                with_digest!(hash, D => rsa::verify_pkcs1::<D>(key, message, signature))
            }
            Operation::Pss(form, hash) => {
                rsa::verify_pss(form, &PssParams::for_hash(hash), key, message, signature)
            }
            Operation::PssShake128 => rsa::verify_shake::<Shake128>(key, message, signature),
            Operation::PssShake256 => rsa::verify_shake::<Shake256>(key, message, signature),
            Operation::Ecdsa(curve, hash) => ec::verify(Some(curve), hash, key, message, signature),
            Operation::MlDsa(set) => mldsa::verify(set, key, message, signature),
        }
    }

    /// Like [`verify`](Self::verify), but with the parameters an X.509 signature
    /// `AlgorithmIdentifier` carried ([`SignatureParams`]).
    ///
    /// Only RSASSA-PSS has parameters that matter (RFC 4055 §3.1): it verifies with the
    /// signature's MGF1 digest (any SHA-2, equal to the message digest or not - RFC 8017 §8.1)
    /// and salt length, after checking that the message digest is that of the algorithm and
    /// the trailer field is 1. Parameters meant for another algorithm are
    /// [`Error::UnsupportedAlgorithm`].
    pub fn verify_with_params(
        self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
        params: SignatureParams,
    ) -> Result<(), Error> {
        let params = match params {
            SignatureParams::None => return self.verify(key, message, signature),
            SignatureParams::RsaPss(params) => params,
        };
        let Kind::One(Operation::Pss(form, hash)) = self.kind() else {
            return Err(Error::UnsupportedAlgorithm);
        };
        if params.hash != hash || params.trailer_field != 1 {
            return Err(Error::UnsupportedAlgorithm);
        }
        rsa::verify_pss(form, &params, key, message, signature)
    }
}

impl Operation {
    pub(super) const fn is_rsa(self) -> bool {
        match self {
            Self::Pkcs1Sha1
            | Self::Pkcs1(_)
            | Self::Pss(..)
            | Self::PssShake128
            | Self::PssShake256 => true,
            Self::Ecdsa(..) | Self::MlDsa(_) => false,
        }
    }

    /// Whether a handshake in either supported version can name this operation.
    pub(super) fn in_handshake(self) -> bool {
        use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};
        // TLS 1.2 names the hash alone for every ECDSA curve.
        let old = if let Self::Ecdsa(_, hash) = self {
            AlgorithmId::of(Kind::EcdsaAnyCurve(hash))
        } else {
            self.id()
        };
        let usage = super::Use::Handshake;
        old.tls_scheme(TLSv1_2, usage).is_some() || self.id().tls_scheme(TLSv1_3, usage).is_some()
    }

    /// Its public name.
    pub(crate) const fn id(self) -> AlgorithmId {
        AlgorithmId::of(Kind::One(self))
    }

    /// The curve of an ECDSA key that makes it.
    pub(crate) const fn curve(self) -> Option<CurveId> {
        match self {
            Self::Ecdsa(curve, _) => Some(curve),
            Self::Pkcs1Sha1
            | Self::Pkcs1(_)
            | Self::Pss(..)
            | Self::PssShake128
            | Self::PssShake256
            | Self::MlDsa(_) => None,
        }
    }

    /// Whether `key` makes such signatures. See [`operation`].
    pub(super) fn fits(self, usage: super::Use, key: &AnyPublicKey) -> bool {
        match self {
            Self::Pkcs1Sha1 | Self::Pkcs1(_) | Self::Pss(RsaForm::RsaEncryption, _) => {
                matches!(key, AnyPublicKey::Rsa(_))
            }
            Self::Pss(RsaForm::RsassaPss, hash) => match key {
                AnyPublicKey::RsaPss(_, PssRestriction::Restricted(params))
                    if usage == super::Use::Chain =>
                {
                    params.hash == hash && params.trailer_field == 1
                }
                AnyPublicKey::RsaPss(_, restriction) => restriction.permits(hash),
                AnyPublicKey::Rsa(_)
                | AnyPublicKey::Ecdsa(_)
                | AnyPublicKey::X25519(_)
                | AnyPublicKey::MlDsa(_) => false,
            },
            Self::PssShake128 | Self::PssShake256 => matches!(
                key,
                AnyPublicKey::Rsa(_) | AnyPublicKey::RsaPss(_, PssRestriction::Unrestricted)
            ),
            Self::Ecdsa(curve, _) => {
                matches!(key, AnyPublicKey::Ecdsa(key) if key.curve() == curve)
            }
            Self::MlDsa(set) => {
                matches!(key, AnyPublicKey::MlDsa(key) if key.parameter_set() == set)
            }
        }
    }
}

/// The operations that `id` names: one for each curve if it leaves that open, or itself.
pub(crate) fn operations(id: AlgorithmId) -> impl Iterator<Item = Operation> {
    let kind = id.kind();
    let named = move |operation: &Operation| match kind {
        Kind::One(itself) => *operation == itself,
        Kind::EcdsaAnyCurve(hash) => {
            matches!(operation, Operation::Ecdsa(_, with) if *with == hash)
        }
    };
    let all = AlgorithmId::ALL.iter().filter_map(|id| id.kind().one());
    all.filter(named)
}

/// What a signature of the algorithm `id` by `key` is, for a policy to judge. `None` if such a
/// key makes no such signature. The parameters of a PSS signature are fixed in a handshake
/// (RFC 8446 §4.2.3), so there a key that demands others does not fit. A certificate states its
/// own mask and salt, which [`AlgorithmId::verify_with_params`] looks at, but not another hash
/// than the key's.
pub(crate) fn operation(
    usage: super::Use,
    id: AlgorithmId,
    key: &AnyPublicKey,
) -> Option<Operation> {
    match id.kind() {
        Kind::One(operation) => operation.fits(usage, key).then_some(operation),
        Kind::EcdsaAnyCurve(hash) => match key {
            AnyPublicKey::Ecdsa(key) => Some(Operation::Ecdsa(key.curve(), hash)),
            AnyPublicKey::Rsa(_)
            | AnyPublicKey::RsaPss(..)
            | AnyPublicKey::X25519(_)
            | AnyPublicKey::MlDsa(_) => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// What every name and spelling stands for, written out a second time: the macro makes two
    /// matches that fit together also if two rows are mixed up, and a policy would permit
    /// something else than it says.
    #[test]
    fn every_name_stands_for_what_it_says() {
        use AlgorithmId as Id;
        use Kind::{EcdsaAnyCurve, One};
        use Operation::{Ecdsa, MlDsa, Pkcs1, Pkcs1Sha1, Pss, PssShake128, PssShake256};
        let (sha256, sha384, sha512) = (HashId::Sha256, HashId::Sha384, HashId::Sha512);
        let (p256, p384, p521) = (CurveId::P256, CurveId::P384, CurveId::P521);
        let (rsae, pss) = (RsaForm::RsaEncryption, RsaForm::RsassaPss);
        let sets = [
            ParameterSet::MlDsa44,
            ParameterSet::MlDsa65,
            ParameterSet::MlDsa87,
        ];
        let expected = [
            (Id::Pkcs1Sha1, "rsa-pkcs1-sha1", One(Pkcs1Sha1)),
            (Id::Pkcs1Sha256, "rsa-pkcs1-sha256", One(Pkcs1(sha256))),
            (Id::Pkcs1Sha384, "rsa-pkcs1-sha384", One(Pkcs1(sha384))),
            (Id::Pkcs1Sha512, "rsa-pkcs1-sha512", One(Pkcs1(sha512))),
            (
                Id::PssRsaeSha256,
                "rsa-pss-rsae-sha256",
                One(Pss(rsae, sha256)),
            ),
            (
                Id::PssRsaeSha384,
                "rsa-pss-rsae-sha384",
                One(Pss(rsae, sha384)),
            ),
            (
                Id::PssRsaeSha512,
                "rsa-pss-rsae-sha512",
                One(Pss(rsae, sha512)),
            ),
            (
                Id::PssPssSha256,
                "rsa-pss-pss-sha256",
                One(Pss(pss, sha256)),
            ),
            (
                Id::PssPssSha384,
                "rsa-pss-pss-sha384",
                One(Pss(pss, sha384)),
            ),
            (
                Id::PssPssSha512,
                "rsa-pss-pss-sha512",
                One(Pss(pss, sha512)),
            ),
            (Id::PssShake128, "rsa-pss-shake128", One(PssShake128)),
            (Id::PssShake256, "rsa-pss-shake256", One(PssShake256)),
            (
                Id::EcdsaSha256AnyCurve,
                "ecdsa-with-sha256",
                EcdsaAnyCurve(sha256),
            ),
            (
                Id::EcdsaSha384AnyCurve,
                "ecdsa-with-sha384",
                EcdsaAnyCurve(sha384),
            ),
            (
                Id::EcdsaSha512AnyCurve,
                "ecdsa-with-sha512",
                EcdsaAnyCurve(sha512),
            ),
            (
                Id::EcdsaP256Sha256,
                "ecdsa-secp256r1-sha256",
                One(Ecdsa(p256, sha256)),
            ),
            (
                Id::EcdsaP256Sha384,
                "ecdsa-secp256r1-sha384",
                One(Ecdsa(p256, sha384)),
            ),
            (
                Id::EcdsaP256Sha512,
                "ecdsa-secp256r1-sha512",
                One(Ecdsa(p256, sha512)),
            ),
            (
                Id::EcdsaP384Sha256,
                "ecdsa-secp384r1-sha256",
                One(Ecdsa(p384, sha256)),
            ),
            (
                Id::EcdsaP384Sha384,
                "ecdsa-secp384r1-sha384",
                One(Ecdsa(p384, sha384)),
            ),
            (
                Id::EcdsaP384Sha512,
                "ecdsa-secp384r1-sha512",
                One(Ecdsa(p384, sha512)),
            ),
            (
                Id::EcdsaP521Sha256,
                "ecdsa-secp521r1-sha256",
                One(Ecdsa(p521, sha256)),
            ),
            (
                Id::EcdsaP521Sha384,
                "ecdsa-secp521r1-sha384",
                One(Ecdsa(p521, sha384)),
            ),
            (
                Id::EcdsaP521Sha512,
                "ecdsa-secp521r1-sha512",
                One(Ecdsa(p521, sha512)),
            ),
            (Id::MlDsa44, "ml-dsa-44", One(MlDsa(sets[0]))),
            (Id::MlDsa65, "ml-dsa-65", One(MlDsa(sets[1]))),
            (Id::MlDsa87, "ml-dsa-87", One(MlDsa(sets[2]))),
        ];
        for (id, name, kind) in expected {
            assert_eq!(id.as_str(), name);
            assert_eq!(name.parse(), Ok(id));
            assert_eq!(id.kind(), kind, "{name}");
            assert_eq!(AlgorithmId::of(kind), id);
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
            let curves: Vec<_> = of(AlgorithmId::of(Kind::EcdsaAnyCurve(hash)))
                .into_iter()
                .map(|operation| {
                    let Operation::Ecdsa(curve, with) = operation else {
                        panic!("{operation:?}")
                    };
                    assert_eq!(with, hash);
                    curve
                })
                .collect();
            assert_eq!(curves.len(), CurveId::ALL.len());
            assert!(CurveId::ALL.iter().all(|curve| curves.contains(curve)));
        }
        let itself = Operation::Pss(RsaForm::RsassaPss, HashId::Sha384);
        assert_eq!(of(itself.id()), [itself]);
    }
}
