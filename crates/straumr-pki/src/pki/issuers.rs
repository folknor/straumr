//! Which keys the issuers of a certificate path may have.
//!
//! This is about the certificates that vouch for others and never about the
//! peer's own. Whether a key may issue can depend on the anchor of the path, so
//! the answer belongs to a whole path. It must not be remembered for a pair of
//! certificates, as the verdict on a signature is.

use alloc::collections::BTreeSet;
use straumr_crypto::{ec::CurveId, keys::AnyPublicKey};

use crate::IssuerConflict;
use crate::signature_registry::SignaturePolicy;

/// The signatures and the issuer keys that a path may have, as [`CertificatePolicyRef`](super::CertificatePolicyRef) takes them.
///
/// The issuer rule is resolved when a policy is built. An implicit choice
/// follows a later change of signatures, an explicit one must still fit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainRules {
    signatures: SignaturePolicy,
    issuers: IssuerPolicy,
    explicit: bool,
}

impl ChainRules {
    /// With the issuer rule that goes with these signatures.
    pub fn implicit(signatures: SignaturePolicy) -> Self {
        let issuers = IssuerPolicy::implicit(&signatures).clone();
        Self {
            signatures,
            issuers,
            explicit: false,
        }
    }

    /// With `requested` as the rule for issuers, or the one that goes with the signatures. A rule
    /// that accepts P-256 where no such signature is permitted is
    /// [`IssuerConflict`].
    pub fn new(
        signatures: SignaturePolicy,
        requested: Option<IssuerPolicy>,
    ) -> Result<Self, IssuerConflict> {
        let Some(issuers) = requested else {
            return Ok(Self::implicit(signatures));
        };
        if !signatures.permits_curve(crate::signature_registry::Use::Chain, CurveId::P256)
            && !issuers.refuses_p256_always()
        {
            return Err(IssuerConflict);
        }
        Ok(Self {
            signatures,
            issuers,
            explicit: true,
        })
    }

    /// A snapshot of a compiled configuration keeps the issuer rule it
    /// advertised, even if its user later changes signature policy.
    pub(super) fn fixed(mut self) -> Self {
        self.explicit = true;
        self
    }

    pub(super) fn with_signatures(
        self,
        signatures: SignaturePolicy,
    ) -> Result<Self, IssuerConflict> {
        Self::new(signatures, self.explicit.then_some(self.issuers))
    }

    pub(super) fn with_issuers(self, issuers: IssuerPolicy) -> Result<Self, IssuerConflict> {
        Self::new(self.signatures, Some(issuers))
    }

    /// The signatures that are permitted.
    pub fn signatures(&self) -> &SignaturePolicy {
        &self.signatures
    }

    /// The rule for the keys of issuers.
    pub fn issuers(&self) -> &IssuerPolicy {
        &self.issuers
    }
}

/// Whether certificate authorities may certify a peer with P-256 keys.
///
/// The default accepts P-256 issuers. See the TLS trust guide for the
/// transition schedule. Every issuer of the path is
/// judged, the trust anchor included even if the peer does not send it, whichever
/// store it came from: a root does not become private by being added by hand. The
/// peer's own key is not judged here, and neither is a certificate that is trusted
/// as itself, since nothing it issued counts. A responder that an issuer authorized to sign
/// OCSP responses is no issuer either: the permitted signatures decide about its key.
///
/// A path that is refused for this gives way to another that holds. Where Windows
/// or macOS decides, the path it chose is judged after its verdict, and there is
/// no other.
///
/// Part of a [`CertificatePolicy`](super::CertificatePolicy), and in straumr-tls of a
/// `ClientPolicy` and a `ServerPolicy`, where it holds for the certificates of clients as
/// well. It trusts nobody by itself. With certificate verification off there is no path, and
/// it is not applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerPolicy(P256);

#[derive(Clone, PartialEq, Eq)]
// Signature-policy conflict checks and the TLS advertisement both ask specifically
// about P-256. A general predicate could not answer whether every anchor refuses it.
// Path selection only needs the decision bound to its anchor.
enum P256 {
    Accepted,
    /// Only below the anchors with these fingerprints.
    Private(BTreeSet<crate::CertSha256>),
    Refused,
}

impl core::fmt::Debug for P256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Accepted => f.write_str("Accepted"),
            Self::Refused => f.write_str("Refused"),
            Self::Private(set) => f.debug_tuple("Private").field(&set.len()).finish(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IssuerRule {
    AllowP256,
    RefuseP256,
}

impl IssuerRule {
    pub(crate) fn refuses(self, key: &AnyPublicKey) -> bool {
        self == Self::RefuseP256
            && matches!(key, AnyPublicKey::Ecdsa(key) if key.curve() == CurveId::P256)
    }

    pub(crate) fn restricts(self) -> bool {
        self == Self::RefuseP256
    }
}

impl IssuerPolicy {
    /// A verifier that cannot identify its chosen path cannot enforce this policy.
    #[doc(hidden)]
    pub fn requires_path(&self) -> bool {
        self.rule(None).restricts()
    }

    /// Before an anchor is known, search only where no exception is needed.
    pub(crate) fn rule(&self, anchor: Option<&crate::CertSha256>) -> IssuerRule {
        match &self.0 {
            P256::Accepted => IssuerRule::AllowP256,
            P256::Private(anchors) if anchor.is_some_and(|a| anchors.contains(a)) => {
                IssuerRule::AllowP256
            }
            P256::Private(_) | P256::Refused => IssuerRule::RefuseP256,
        }
    }

    pub(super) fn implicit(
        signatures: &crate::signature_registry::SignaturePolicy,
    ) -> &'static Self {
        use crate::signature_registry::Use;
        static DEFAULT: std::sync::LazyLock<IssuerPolicy> =
            std::sync::LazyLock::new(IssuerPolicy::default);
        static STRICT: IssuerPolicy = IssuerPolicy::refuse_p256();
        let p256 = signatures.permits_curve(Use::Chain, CurveId::P256);
        if p256 { &DEFAULT } else { &STRICT }
    }

    /// Accepts issuers with P-256 keys.
    pub const fn accept_p256() -> Self {
        Self(P256::Accepted)
    }

    /// Refuses them, except below the private authorities named here, each by the
    /// SHA-256 fingerprint of its certificate.
    ///
    /// Naming one is a statement about its whole hierarchy: any issuer below it
    /// may then have a P-256 key, whatever key the authority has itself. It counts
    /// where exactly that certificate is the trust anchor of the path, and for no
    /// other certificate of the same key. It does not make the authority trusted.
    ///
    /// Where Windows or macOS decides, the anchor is the last certificate of the
    /// path the system chose. Windows can trust that one because of a certificate
    /// trust list, which has a chain of its own with an anchor of its own. Both
    /// have to be named then.
    pub fn only_private_p256(anchors: impl IntoIterator<Item = crate::CertSha256>) -> Self {
        let anchors: BTreeSet<_> = anchors.into_iter().collect();
        if anchors.is_empty() {
            Self::refuse_p256()
        } else {
            Self(P256::Private(anchors))
        }
    }

    /// Refuses them without exception.
    pub const fn refuse_p256() -> Self {
        Self(P256::Refused)
    }

    /// Whether no anchor makes a P-256 issuer acceptable.
    #[doc(hidden)]
    pub fn refuses_p256_always(&self) -> bool {
        matches!(self.0, P256::Refused)
    }
}

impl Default for IssuerPolicy {
    fn default() -> Self {
        Self::accept_p256()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_empty_private_set_is_unconditional_refusal() {
        let empty = IssuerPolicy::only_private_p256([]);
        assert_eq!(empty, IssuerPolicy::refuse_p256());
        assert!(empty.rule(None).restricts() && empty.refuses_p256_always());
        assert!(
            empty
                .rule(Some(&crate::CertSha256::of_der(&[0; 32])))
                .restricts()
        );
        assert_eq!(IssuerPolicy::default(), IssuerPolicy::accept_p256());
    }
}
