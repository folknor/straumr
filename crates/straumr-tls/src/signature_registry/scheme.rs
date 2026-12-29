//! What the signature schemes of TLS stand for, in each version, for what is offered and for
//! what is checked alike.

use super::algorithm::{AlgorithmId, Kind, Operation, RsaForm};
use super::{Use, find_by_oid};
use crate::tls::ProtocolVersion;
use crate::tls::codec::SignatureScheme;
use alloc::vec::Vec;
use straumr_crypto::hash::HashId;
use straumr_crypto::keys::{AnyPublicKey, PssParams};
use straumr_crypto::mldsa::ParameterSet;

/// The schemes this crate can verify, in the order they are offered. An RSA key also signs in
/// this order.
///
/// The order is decided here. That none is missing, repeated or without a meaning is checked
/// when this is compiled.
pub(crate) const SCHEMES: [SignatureScheme; 15] = [
    SignatureScheme::MLDSA87,
    SignatureScheme::MLDSA65,
    SignatureScheme::MLDSA44,
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ECDSA_SECP521R1_SHA512,
    // Both PSS families have all three digests. A PSS key may pin one.
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
    SignatureScheme::RSA_PSS_PSS_SHA256,
    SignatureScheme::RSA_PSS_PSS_SHA384,
    SignatureScheme::RSA_PSS_PSS_SHA512,
    // Some TLS 1.2 servers with an RSA key sign nothing else (Mbed TLS).
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

const fn pkcs1_scheme(hash: HashId) -> SignatureScheme {
    match hash {
        HashId::Sha256 => SignatureScheme::RSA_PKCS1_SHA256,
        HashId::Sha384 => SignatureScheme::RSA_PKCS1_SHA384,
        HashId::Sha512 => SignatureScheme::RSA_PKCS1_SHA512,
    }
}

const fn pss_scheme(form: RsaForm, hash: HashId) -> SignatureScheme {
    match (form, hash) {
        (RsaForm::RsaEncryption, HashId::Sha256) => SignatureScheme::RSA_PSS_RSAE_SHA256,
        (RsaForm::RsaEncryption, HashId::Sha384) => SignatureScheme::RSA_PSS_RSAE_SHA384,
        (RsaForm::RsaEncryption, HashId::Sha512) => SignatureScheme::RSA_PSS_RSAE_SHA512,
        (RsaForm::RsassaPss, HashId::Sha256) => SignatureScheme::RSA_PSS_PSS_SHA256,
        (RsaForm::RsassaPss, HashId::Sha384) => SignatureScheme::RSA_PSS_PSS_SHA384,
        (RsaForm::RsassaPss, HashId::Sha512) => SignatureScheme::RSA_PSS_PSS_SHA512,
    }
}

/// The code point is for the hash in TLS 1.2, and in TLS 1.3 for the curve whose natural hash
/// that is besides.
pub(crate) const fn ecdsa_scheme(hash: HashId) -> SignatureScheme {
    match hash {
        HashId::Sha256 => SignatureScheme::ECDSA_SECP256R1_SHA256,
        HashId::Sha384 => SignatureScheme::ECDSA_SECP384R1_SHA384,
        HashId::Sha512 => SignatureScheme::ECDSA_SECP521R1_SHA512,
    }
}

pub(crate) const fn mldsa_scheme(set: ParameterSet) -> SignatureScheme {
    match set {
        ParameterSet::MlDsa44 => SignatureScheme::MLDSA44,
        ParameterSet::MlDsa65 => SignatureScheme::MLDSA65,
        ParameterSet::MlDsa87 => SignatureScheme::MLDSA87,
    }
}

/// The kind of signature, which is the same for a code point in every version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Pkcs1,
    Pss,
    Ecdsa,
    MlDsa,
}

/// Where a scheme is defined.
#[derive(Clone, Copy)]
enum Defined {
    Everywhere,
    /// TLS 1.3 keeps it for the signatures of certificates.
    NotInTls13Handshakes,
    Tls12,
    Tls13,
}

impl Defined {
    const fn holds(self, tls12: bool, usage: Use) -> bool {
        match self {
            Self::Everywhere => true,
            Self::NotInTls13Handshakes => tls12 || matches!(usage, Use::Chain),
            Self::Tls12 => tls12,
            Self::Tls13 => !tls12,
        }
    }

    const fn overlaps(self, other: Self) -> bool {
        let uses = [Use::Handshake, Use::Chain];
        let mut at = 0;
        while at < uses.len() {
            if self.holds(true, uses[at]) && other.holds(true, uses[at])
                || self.holds(false, uses[at]) && other.holds(false, uses[at])
            {
                return true;
            }
            at += 1;
        }
        false
    }
}

/// The scheme of an algorithm.
#[derive(Clone, Copy)]
struct Scheme {
    code: SignatureScheme,
    family: Family,
    defined: Defined,
}

/// The one place that says which scheme an algorithm has and where, or that it has none.
///
/// In TLS 1.2 a scheme is a hash and a kind of key (RFC 5246 §7.4.1.4.1), so an ECDSA
/// one goes with any curve: a P-384 key may sign with `(sha256, ecdsa)`, which
/// wolfSSL does. TLS 1.3 gave the same code points one curve each (RFC 8446 §4.2.3),
/// and keeps RSA PKCS#1 v1.5 for the signatures of certificates.
const fn scheme(id: AlgorithmId) -> Option<Scheme> {
    let (code, family, defined) = match id.kind() {
        Kind::EcdsaAnyCurve(hash) => (ecdsa_scheme(hash), Family::Ecdsa, Defined::Tls12),
        Kind::One(operation) => match operation {
            Operation::Pkcs1(hash) => (
                pkcs1_scheme(hash),
                Family::Pkcs1,
                Defined::NotInTls13Handshakes,
            ),
            Operation::Pss(form, hash) => {
                (pss_scheme(form, hash), Family::Pss, Defined::Everywhere)
            }
            Operation::Ecdsa(curve, hash) => {
                if curve.natural_hash() as u8 != hash as u8 {
                    return None;
                }
                (ecdsa_scheme(hash), Family::Ecdsa, Defined::Tls13)
            }
            Operation::MlDsa(set) => (mldsa_scheme(set), Family::MlDsa, Defined::Tls13),
            Operation::Pkcs1Sha1 | Operation::PssShake128 | Operation::PssShake256 => return None,
        },
    };
    Some(Scheme {
        code,
        family,
        defined,
    })
}

// A code point stands for one algorithm at most wherever it is defined, and for one family
// everywhere. `SCHEMES` has each of them once, and nothing else.
const _: () = {
    let all = AlgorithmId::ALL;
    let mut offered = 0;
    while offered < SCHEMES.len() {
        let mut meant = false;
        let mut at = 0;
        while at < all.len() {
            if let Some(scheme) = scheme(all[at]) {
                meant |= scheme.code.codepoint() == SCHEMES[offered].codepoint();
            }
            at += 1;
        }
        assert!(meant, "an offered scheme is that of no algorithm");
        let mut later = offered + 1;
        while later < SCHEMES.len() {
            assert!(
                SCHEMES[offered].codepoint() != SCHEMES[later].codepoint(),
                "offered twice"
            );
            later += 1;
        }
        offered += 1;
    }
    let mut at = 0;
    while at < all.len() {
        if let Some(one) = scheme(all[at]) {
            let mut listed = false;
            let mut offered = 0;
            while offered < SCHEMES.len() {
                listed |= SCHEMES[offered].codepoint() == one.code.codepoint();
                offered += 1;
            }
            assert!(
                one.defined.overlaps(one.defined),
                "a scheme that is defined nowhere"
            );
            assert!(listed, "the scheme of an algorithm is not in SCHEMES");
            let mut later = at + 1;
            while later < all.len() {
                if let Some(other) = scheme(all[later])
                    && one.code.codepoint() == other.code.codepoint()
                {
                    assert!(
                        !one.defined.overlaps(other.defined),
                        "one scheme for two algorithms"
                    );
                    assert!(
                        one.family as u8 == other.family as u8,
                        "one scheme for two families"
                    );
                }
                later += 1;
            }
        }
        at += 1;
    }
};

impl AlgorithmId {
    /// The scheme that stands for this in `version`, or `None` if there is none.
    pub(crate) fn tls_scheme(
        self,
        version: ProtocolVersion,
        usage: Use,
    ) -> Option<SignatureScheme> {
        let tls12 = match version {
            ProtocolVersion::TLSv1_2 => true,
            ProtocolVersion::TLSv1_3 => false,
            ProtocolVersion::SSLv3
            | ProtocolVersion::TLSv1_0
            | ProtocolVersion::TLSv1_1
            | ProtocolVersion::Unknown(_) => return None,
        };
        let scheme = scheme(self).filter(|scheme| scheme.defined.holds(tls12, usage))?;
        Some(scheme.code)
    }
}

/// The algorithm that a TLS signature scheme stands for in `version`, or `None`
/// for one that is not defined there or that nothing here verifies.
///
/// In TLS 1.2 an ECDSA scheme names a hash and goes with any curve (RFC 5246 §7.4.1.4.1). TLS
/// 1.3 binds the curve too (RFC 8446 §4.2.3), and keeps RSA PKCS#1 v1.5 for the signatures of
/// certificates. Nothing here
/// verifies EdDSA or Brainpool. The [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/#tls-signaturescheme)
/// assigns ML-DSA-44, -65 and -87 to 0x0904, 0x0905 and 0x0906 for TLS 1.3.
pub fn find_by_tls_scheme(
    version: ProtocolVersion,
    usage: Use,
    scheme: SignatureScheme,
) -> Option<AlgorithmId> {
    let mut all = AlgorithmId::ALL.iter().copied();
    all.find(|id| id.tls_scheme(version, usage) == Some(scheme))
}

/// Kinds of schemes, whether the version at hand defines them or not. One that nothing here
/// verifies is of none.
impl SignatureScheme {
    fn family(self) -> Option<Family> {
        let mut all = AlgorithmId::ALL.iter().filter_map(|id| scheme(*id));
        all.find(|scheme| scheme.code == self)
            .map(|scheme| scheme.family)
    }

    /// ECDSA with one of the hashes that this crate has.
    pub(crate) fn is_ecdsa(self) -> bool {
        self.family() == Some(Family::Ecdsa)
    }

    /// RSASSA-PKCS1-v1_5 or RSASSA-PSS.
    pub(crate) fn is_rsa(self) -> bool {
        matches!(self.family(), Some(Family::Pkcs1 | Family::Pss))
    }

    /// One of the `rsa_pkcs1_*` schemes. RFC 8446 §4.4.3 forbids these in a TLS 1.3
    /// `CertificateVerify`. In TLS 1.3 they stand for signatures of certificates alone.
    pub(crate) fn is_rsa_pkcs1(self) -> bool {
        self.family() == Some(Family::Pkcs1)
    }
}

/// The schemes that a TLS 1.2 `CertificateRequest` has to list for this signature on
/// a certificate, or `None` if the wire has no name for it. For PSS that depends on
/// the kind of key that made it, so if `issuer` is not known both have to be there.
pub(crate) fn tls12_names(
    algorithm: &crate::x509::SignatureAlgorithmIdentifier<'_>,
    issuer: Option<&AnyPublicKey>,
) -> Option<Vec<SignatureScheme>> {
    if let Some(params) = algorithm.pss_params() {
        // The schemes are for one mask and one length of the salt.
        if *params != PssParams::for_hash(params.hash()) {
            return None;
        }
        let rsae = pss_scheme(RsaForm::RsaEncryption, params.hash());
        let pss = pss_scheme(RsaForm::RsassaPss, params.hash());
        return Some(match issuer {
            Some(AnyPublicKey::Rsa(_)) => alloc::vec![rsae],
            Some(AnyPublicKey::RsaPss(..)) => alloc::vec![pss],
            // A namesake with a key of another kind says nothing of who made it.
            Some(AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_))
            | None => alloc::vec![rsae, pss],
        });
    }
    let id = find_by_oid(algorithm.oid())?;
    if id == AlgorithmId::Pkcs1Sha1 {
        return Some(alloc::vec![SignatureScheme::RSA_PKCS1_SHA1]);
    }
    let name = id.tls_scheme(ProtocolVersion::TLSv1_2, Use::Chain)?;
    Some(alloc::vec![name])
}
