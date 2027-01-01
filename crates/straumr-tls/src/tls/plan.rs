//! What a configuration comes to: the versions, groups, suites and signature
//! schemes that go together. The engines follow a plan and derive nothing.
//!
//! A client offers only what it will accept, as far as the wire has words for it.
//! What a scheme means depends on the version, and in TLS 1.2 on the groups and the
//! suites beside it. RSA sizes cannot be said in any version, nor the curve of a
//! client's key in TLS 1.2. Those are checked on the real key and nowhere else.

use super::config::ConfigError;
use super::crypto::{SuiteParams, default_suites};
use super::groups::{Group12, NamedGroup};
use super::policy::groups;
use super::{ProtocolVersion, SupportedCipherSuite};
use crate::signature_registry::{
    SCHEMES, SigKind, SignaturePolicy, SignatureScheme, Use, find_by_tls_scheme, operations,
};
use crate::version::Versions;
use alloc::vec::Vec;
use straumr_crypto::ec::CurveId;
use straumr_pki::IssuerPolicy;

/// What is asked for. The plan can be less, and never more.
#[derive(Clone, Copy)]
pub(crate) struct Wanted<'a> {
    pub versions: Versions,
    /// Best first, without repetitions.
    pub groups: &'a [NamedGroup],
    /// `None` is every suite in the order that suits this CPU.
    pub suites: Option<&'a [SupportedCipherSuite]>,
    pub signatures: &'a SignaturePolicy,
    pub issuers: &'a IssuerPolicy,
}

impl Wanted<'_> {
    fn wants(&self, version: ProtocolVersion) -> bool {
        self.versions.each().contains(&version)
    }

    /// Without repetitions, for the versions wanted.
    fn suites(&self) -> Vec<SuiteParams> {
        let all = match self.suites {
            Some(list) => list.iter().map(|suite| suite.params()).collect(),
            None => self
                .versions
                .each()
                .iter()
                .copied()
                .flat_map(default_suites)
                .collect::<Vec<_>>(),
        };
        let mut suites: Vec<SuiteParams> = Vec::with_capacity(all.len());
        for suite in all {
            if self.wants(suite.version()) && !suites.iter().any(|s| s.id == suite.id) {
                suites.push(suite);
            }
        }
        suites
    }

    /// The versions that the range, `suites` and the groups leave, before
    /// anything is asked about signatures. The same for both roles.
    fn negotiable(&self, suites: &[SuiteParams]) -> Result<Versions, ConfigError> {
        if self.groups.is_empty() {
            return Err(ConfigError::NoUsableGroups);
        }
        let has = |version| suites.iter().any(|s| s.version() == version);
        let (new, old) = (has(ProtocolVersion::TLSv1_3), has(ProtocolVersion::TLSv1_2));
        if !new && !old {
            return Err(ConfigError::NoUsableCipherSuites);
        }
        let old = old && self.groups.iter().any(|g| g.tls12().is_some());
        Versions::from_flags(old, new).ok_or(ConfigError::NoUsableGroups)
    }

    /// Whether a server of TLS 1.2 that takes this ECDSA scheme is accepted with
    /// whichever curve it has. That is one of our groups (RFC 8422 section 5.3), so
    /// without a curve among them there is no such server.
    fn safe_in_tls12(&self, scheme: SignatureScheme) -> bool {
        let v12 = ProtocolVersion::TLSv1_2;
        let Some(id) = find_by_tls_scheme(v12, Use::Proof, scheme) else {
            return false;
        };
        let mut curves = self.groups.iter().filter_map(|g| g.signing_curve());
        let permitted = |on: CurveId| {
            operations(id).any(|op| op.curve() == Some(on) && self.signatures.has(Use::Proof, op))
        };
        let first = curves.next();
        first.is_some_and(permitted) && curves.all(permitted)
    }
}

struct Signatures<'a> {
    signatures: &'a SignaturePolicy,
    issuers: &'a IssuerPolicy,
}

/// Absent when there is no advice. An empty extension is invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advice(Option<Vec<SignatureScheme>>);

impl Advice {
    pub(crate) fn new(schemes: Vec<SignatureScheme>) -> Self {
        Self((!schemes.is_empty()).then_some(schemes))
    }
    pub(crate) fn list(&self) -> Option<&[SignatureScheme]> {
        self.0.as_deref()
    }
}

fn possible(policy: &SignaturePolicy, version: ProtocolVersion, scheme: SignatureScheme) -> bool {
    find_by_tls_scheme(version, Use::Proof, scheme)
        .is_some_and(|id| policy.permits_some(Use::Proof, id))
}

fn handshake_schemes(policy: &SignaturePolicy, version: ProtocolVersion) -> Vec<SignatureScheme> {
    SCHEMES
        .into_iter()
        .filter(|&s| possible(policy, version, s))
        .collect()
}

impl Signatures<'_> {
    /// `signature_algorithms_cert` for `versions`. This is advice: a value stays if it
    /// means something permitted in one of them. Authorities with P-256 keys are left
    /// out if they are refused whoever is the anchor.
    fn certificate_schemes(&self, versions: Versions) -> Advice {
        let p256 = !self.issuers.refuses_p256_always();
        let takes = |scheme: &SignatureScheme| {
            versions.each().iter().any(|&version| {
                find_by_tls_scheme(version, Use::Chain, *scheme).is_some_and(|id| {
                    operations(id).any(|op| {
                        (p256 || op.curve() != Some(CurveId::P256))
                            && self.signatures.has(Use::Chain, op)
                    })
                })
            })
        };
        Advice::new(SCHEMES.into_iter().filter(takes).collect())
    }
}

use super::policy::Offer;
impl Offer {
    /// The requested groups stay as they are, then TLS 1.3 has precedence, and then
    /// as much as possible is offered.
    ///
    /// `shares` are some of those by default, or `None` for all of them.
    ///
    /// This does not work by striking out what is not acceptable until nothing
    /// changes. An ECDSA scheme can be unacceptable because of the suites of TLS 1.2,
    /// and is what TLS 1.3 needs once those are gone.
    pub(crate) fn new(
        wanted: &Wanted<'_>,
        shares: Option<&[NamedGroup]>,
    ) -> Result<Self, ConfigError> {
        let (v12, v13) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
        let signatures = Signatures {
            signatures: wanted.signatures,
            issuers: wanted.issuers,
        };
        let suites = wanted.suites();
        let negotiable = wanted.negotiable(&suites)?;
        let new = if negotiable == Versions::Tls12 {
            Vec::new()
        } else {
            handshake_schemes(wanted.signatures, v13)
        };
        let has = |kind| {
            negotiable != Versions::Tls13 && suites.iter().any(|s| s.authentication() == Some(kind))
        };

        let old_rsa: Vec<_> = SCHEMES
            .into_iter()
            .filter(|s| has(SigKind::Rsa) && s.is_rsa() && possible(wanted.signatures, v12, *s))
            .collect();
        let safe = |s: &SignatureScheme| wanted.safe_in_tls12(*s);
        let old_ecdsa: Vec<_> = if !has(SigKind::Ecdsa) {
            Vec::new()
        } else if new.is_empty() {
            let all = SCHEMES.into_iter().filter(|s| s.is_ecdsa());
            all.filter(safe).collect()
        } else {
            // The list is shared. What TLS 1.3 has in it a server of TLS 1.2 can take.
            let shared: Vec<_> = new.iter().copied().filter(|s| s.is_ecdsa()).collect();
            if shared.iter().all(safe) {
                shared
            } else {
                Vec::new()
            }
        };

        let versions = Versions::from_flags(
            !old_rsa.is_empty() || !old_ecdsa.is_empty(),
            !new.is_empty(),
        )
        .ok_or(ConfigError::NoUsableSignatureSchemes)?;
        if versions == Versions::Tls12 && shares.is_some() {
            return Err(ConfigError::FirstSharesWithoutTls13);
        }
        let signs = |kind| match kind {
            None => !new.is_empty(),
            Some(SigKind::Rsa) => !old_rsa.is_empty(),
            Some(SigKind::Ecdsa) => !old_ecdsa.is_empty(),
        };
        let listed =
            |s: &SignatureScheme| [&new, &old_rsa, &old_ecdsa].iter().any(|l| l.contains(s));
        Ok(Self {
            versions,
            groups: Groups::new(wanted.groups, versions),
            first_shares: if versions == Versions::Tls12 {
                Vec::new()
            } else {
                shares.map_or_else(|| groups::first_shares(wanted.groups), <[_]>::to_vec)
            },
            cipher_suites: suites
                .iter()
                .filter(|s| signs(s.authentication()))
                .map(|s| s.id)
                .collect(),
            signature_schemes: SCHEMES.into_iter().filter(listed).collect(),
            advice: signatures.certificate_schemes(versions),
        })
    }
}

/// The single ordered advertisement and the exchanges available if TLS 1.2 wins.
/// Only the final version set accounts for restrictions on signatures as well as suites.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Groups {
    offered: Vec<NamedGroup>,
    legacy: Vec<Group12>,
}
impl Groups {
    pub(crate) fn new(wanted: &[NamedGroup], versions: Versions) -> Self {
        let legacy: Vec<_> = if versions == Versions::Tls13 {
            Vec::new()
        } else {
            wanted.iter().filter_map(|g| g.tls12()).collect()
        };
        let offered = if versions == Versions::Tls12 {
            legacy.iter().copied().map(Group12::name).collect()
        } else {
            wanted.to_vec()
        };
        Self { offered, legacy }
    }
    pub(crate) fn offered(&self) -> &[NamedGroup] {
        &self.offered
    }
    pub(crate) fn tls12(&self) -> &[Group12] {
        &self.legacy
    }
}

/// What a server serves.
#[derive(Clone, Debug)]
pub(crate) struct ServerPlan {
    pub versions: Versions,
    /// Best first.
    pub groups: Groups,
    /// Those of TLS 1.2 are of the kind that the server's key needs.
    pub suites: Vec<SuiteParams>,
}

impl ServerPlan {
    /// For a server whose key goes with suites of this `kind`. The versions wanted are
    /// those in which it can sign, so there is a permitted signature in each. That is also
    /// one that a client could make, if the server asks for certificates.
    pub(crate) fn new(wanted: &Wanted<'_>, kind: Option<SigKind>) -> Result<Self, ConfigError> {
        let mut suites = wanted.suites();
        suites.retain(|s| s.authentication().is_none_or(|needed| Some(needed) == kind));
        let versions = wanted.negotiable(&suites)?;
        // The groups can rule out TLS 1.2 even when the key and suites allow it.
        suites.retain(|s| versions.each().contains(&s.version()));
        Ok(Self {
            versions,
            groups: Groups::new(wanted.groups, versions),
            suites,
        })
    }

    pub(crate) fn suites12(&self) -> Vec<super::crypto::Suite12> {
        self.suites
            .iter()
            .copied()
            .filter_map(SuiteParams::tls12)
            .collect()
    }
    pub(crate) fn suites13(&self) -> Vec<super::crypto::Suite13> {
        self.suites
            .iter()
            .copied()
            .filter_map(SuiteParams::tls13)
            .collect()
    }
}

/// TLS 1.2 has one list for the handshake and chain. Listing what
/// is permitted only on certificates could invite an unacceptable proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request12 {
    pub schemes: Vec<SignatureScheme>,
    pub certificate_types: Vec<SigKind>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request13 {
    pub schemes: Vec<SignatureScheme>,
    pub certificate_schemes: Advice,
}

impl Request13 {
    pub(crate) fn new(signatures: &SignaturePolicy, issuers: &IssuerPolicy) -> Self {
        let plan = Signatures {
            signatures,
            issuers,
        };
        Self {
            schemes: handshake_schemes(signatures, ProtocolVersion::TLSv1_3),
            certificate_schemes: plan.certificate_schemes(Versions::Tls13),
        }
    }
}

impl Request12 {
    pub(crate) fn new(signatures: &SignaturePolicy) -> Self {
        let schemes = handshake_schemes(signatures, ProtocolVersion::TLSv1_2);
        Self {
            certificate_types: Self::types(&schemes),
            schemes,
        }
    }

    /// `ClientCertificateType` of TLS 1.2 for the kinds of keys in `schemes`.
    fn types(schemes: &[SignatureScheme]) -> Vec<SigKind> {
        [SigKind::Rsa, SigKind::Ecdsa]
            .into_iter()
            .filter(|kind| schemes.iter().any(|&scheme| kind.accepts(scheme)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    use super::*;
    use crate::signature_registry::AlgorithmId as Id;

    const P256: u16 = 0x0403;
    const P384: u16 = 0x0503;
    const PSS: [u16; 6] = [0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b];
    const PKCS1: [u16; 2] = [0x0401, 0x0501];
    const PUBLIC: &[NamedGroup] = &groups::CLIENT;

    /// PUBLIC without P-256 for authentication.
    fn no_p256() -> SignaturePolicy {
        let mut policy = SignaturePolicy::empty();
        for id in [
            Id::Pkcs1Sha256,
            Id::Pkcs1Sha384,
            Id::PssRsaeSha256,
            Id::PssRsaeSha384,
            Id::PssRsaeSha512,
            Id::PssPssSha256,
            Id::PssPssSha384,
            Id::PssPssSha512,
            Id::EcdsaP384Sha256,
            Id::EcdsaP384Sha384,
        ] {
            policy = policy.permit(id);
        }
        policy
    }

    fn plan(
        versions: Versions,
        groups: &[NamedGroup],
        suites: Option<&[SupportedCipherSuite]>,
        signatures: &SignaturePolicy,
    ) -> Result<Offer, ConfigError> {
        let issuers = &IssuerPolicy::accept_p256();
        let wanted = Wanted {
            versions,
            groups,
            suites,
            signatures,
            issuers,
        };
        Offer::new(&wanted, None)
    }

    #[test]
    fn default_suite_order_follows_the_versions() {
        use ProtocolVersion::{TLSv1_2, TLSv1_3};
        for (versions, order) in [
            (Versions::Both, &[TLSv1_3, TLSv1_2][..]),
            (Versions::Tls12, &[TLSv1_2]),
            (Versions::Tls13, &[TLSv1_3]),
        ] {
            let wanted = Wanted {
                versions,
                groups: &groups::CLIENT,
                suites: None,
                signatures: &SignaturePolicy::modern(),
                issuers: &IssuerPolicy::accept_p256(),
            };
            let actual: Vec<_> = wanted.suites().iter().map(|p| p.id.wire()).collect();
            let expected: Vec<_> = order
                .iter()
                .copied()
                .flat_map(default_suites)
                .map(|p| p.id.wire())
                .collect();
            assert_eq!(actual, expected);
        }
    }

    /// What it says: the versions, whether there are ECDSA and RSA suites of TLS 1.2,
    /// and the schemes.
    fn offer(plan: &Offer) -> (Versions, bool, bool, Vec<u16>) {
        let kind = |kind| {
            let mut suites = plan.cipher_suites.iter();
            suites.any(|s| s.params().authentication() == Some(kind))
        };
        let schemes = plan
            .signature_schemes
            .iter()
            .map(|s| s.codepoint())
            .collect();
        (
            plan.versions,
            kind(SigKind::Ecdsa),
            kind(SigKind::Rsa),
            schemes,
        )
    }

    fn list(parts: &[&[u16]]) -> Vec<u16> {
        parts.concat()
    }

    /// The groups decide which ECDSA servers of TLS 1.2 there can be, and the shared
    /// list whether they can be told what is not accepted.
    #[test]
    fn tls12_offers_ecdsa_only_if_every_answer_is_acceptable() {
        let (public, strict) = (SignaturePolicy::modern(), no_p256());
        let all = list(&[&[P256, P384], &PSS, &PKCS1]);
        let strong = list(&[&[P384], &PSS, &PKCS1]);
        for (groups, policy, versions, ecdsa, rsa, schemes) in [
            (PUBLIC, &public, Versions::Both, true, true, &all),
            (
                &[X25519MlKem768],
                &public,
                Versions::Tls13,
                false,
                false,
                &list(&[&[P256, P384], &PSS]),
            ),
            (&[Secp384r1], &public, Versions::Both, true, true, &all),
            (&[X25519], &public, Versions::Both, false, true, &all),
            (&[Secp256r1], &public, Versions::Both, true, true, &all),
            (PUBLIC, &strict, Versions::Both, false, true, &strong),
            (&[Secp384r1], &strict, Versions::Both, true, true, &strong),
            (&[X25519], &strict, Versions::Both, false, true, &strong),
            (&[Secp256r1], &strict, Versions::Both, false, true, &strong),
        ] {
            let plan = plan(Versions::Both, groups, None, policy).unwrap();
            let expected = (versions, ecdsa, rsa, schemes.clone());
            assert_eq!(offer(&plan), expected, "{groups:?}");
        }
        // Without TLS 1.3 beside it, 0x0403 says SHA-256 with P-384.
        let old = plan(Versions::Tls12, &[Secp384r1], None, &strict).unwrap();
        let expected = list(&[&[P256, P384], &PSS, &PKCS1]);
        assert_eq!(offer(&old), (Versions::Tls12, true, true, expected));
    }

    /// Without RSA nothing is left of TLS 1.2, and the scheme that was not acceptable
    /// because of it is what TLS 1.3 needs.
    #[test]
    fn what_tls12_cannot_have_is_still_offered_in_tls13() {
        let mut policy = no_p256();
        policy.min_rsa_bits = SignaturePolicy::MAX_RSA_BITS + 1;
        let plan = plan(Versions::Both, PUBLIC, None, &policy).unwrap();
        let expected = (Versions::Tls13, false, false, alloc::vec![P384]);
        assert_eq!(offer(&plan), expected);
        assert_eq!(plan.groups(), PUBLIC);
        assert_eq!(plan.cipher_suites.len(), 3);
        assert_eq!(
            super::tests::plan(Versions::Tls12, PUBLIC, None, &policy),
            Err(ConfigError::NoUsableSignatureSchemes)
        );
    }

    #[test]
    fn suites_of_one_kind_leave_the_schemes_of_the_other_to_tls13() {
        use SupportedCipherSuite as Suite;
        const NEW: Suite = Suite::Aes128GcmSha256;
        const ECDSA: Suite = Suite::EcdheEcdsaAes128GcmSha256;
        const RSA: Suite = Suite::EcdheRsaAes128GcmSha256;
        let policy = &SignaturePolicy::modern();
        let of = |versions, groups: &[_], suites: &[_]| {
            plan(versions, groups, Some(suites), policy).map(|p| offer(&p))
        };
        let both = Versions::Both;
        assert_eq!(
            of(both, &[Secp384r1], &[ECDSA, NEW]).unwrap(),
            (both, true, false, list(&[&[P256, P384], &PSS]))
        );
        assert_eq!(
            of(both, &[Secp384r1], &[NEW, RSA]).unwrap(),
            (both, false, true, list(&[&[P256, P384], &PSS, &PKCS1]))
        );
        assert_eq!(
            of(both, &[X25519], &[ECDSA, NEW]).unwrap(),
            (Versions::Tls13, false, false, list(&[&[P256, P384], &PSS]))
        );
        // No curve for a certificate among the groups.
        assert_eq!(
            of(both, &[X25519], &[ECDSA]),
            Err(ConfigError::NoUsableSignatureSchemes)
        );
        assert_eq!(
            of(Versions::Tls12, &[Secp256r1], &[RSA]).unwrap(),
            (Versions::Tls12, false, true, list(&[&PSS, &PKCS1]))
        );
    }

    /// An ECDSA signature by the curve and the number that a TLS 1.2 server puts on it.
    /// TLS 1.3 has the first and the last.
    const SIGNATURES: [(Id, u16, u16); 4] = [
        (Id::EcdsaP256Sha256, 0x17, P256),
        (Id::EcdsaP384Sha256, 0x18, P256),
        (Id::EcdsaP256Sha384, 0x17, P384),
        (Id::EcdsaP384Sha384, 0x18, P384),
    ];
    const NEW: u16 = 0x1301;
    const ECDSA: u16 = 0xc02b;
    const RSA: u16 = 0xc02f;

    /// One question to the planner, in numbers of the wire. `accepted` has the curve and
    /// the scheme.
    #[derive(Debug)]
    struct Question {
        tls13: bool,
        accepted: Vec<(u16, u16)>,
        pss: bool,
        groups: Vec<u16>,
        suites: Vec<u16>,
    }

    /// The versions, the groups, the suites and the schemes.
    type Answer = (Versions, Vec<u16>, Vec<u16>, Vec<u16>);

    impl Question {
        /// How many bits tell one from another.
        const BITS: u32 = 14;

        fn new(bits: u32) -> Self {
            let on = |bit: usize| bits >> bit & 1 == 1;
            let pick = |from: usize, all: &[u16]| -> Vec<u16> {
                let picked = all.iter().enumerate().filter(|(i, _)| on(from + i));
                picked.map(|(_, number)| *number).collect()
            };
            let signatures = SIGNATURES.iter().enumerate().filter(|(i, _)| on(*i));
            Self {
                accepted: signatures.map(|(_, s)| (s.1, s.2)).collect(),
                pss: on(4),
                groups: pick(5, &[0x11ec, 0x11ed, 0x18, 0x1d, 0x17]),
                suites: pick(10, &[NEW, ECDSA, RSA]),
                tls13: on(13),
            }
        }

        fn ask(&self) -> Result<Answer, ConfigError> {
            let mut policy = SignaturePolicy::empty();
            for (id, curve, scheme) in SIGNATURES {
                if self.accepted.contains(&(curve, scheme)) {
                    policy = policy.permit(id);
                }
            }
            if self.pss {
                policy = policy.permit(Id::PssRsaeSha256);
            }
            let group = |g: &u16| NamedGroup::from_codepoint(*g).unwrap();
            let suite = |s: &u16| SupportedCipherSuite::from_codepoint(*s).unwrap();
            let groups: Vec<_> = self.groups.iter().map(group).collect();
            let suites: Vec<_> = self.suites.iter().map(suite).collect();
            let range = if self.tls13 {
                Versions::Both
            } else {
                Versions::Tls12
            };
            plan(range, &groups, Some(&suites), &policy).map(|plan| {
                let expected =
                    self.groups.iter().copied().filter(|g| {
                        plan.versions != Versions::Tls13 && !matches!(g, 0x11ec | 0x11ed)
                    });
                assert!(
                    plan.groups
                        .tls12()
                        .iter()
                        .map(|g| g.name().codepoint())
                        .eq(expected)
                );
                (
                    plan.versions,
                    plan.groups().iter().map(|g| g.codepoint()).collect(),
                    plan.cipher_suites.iter().map(|s| s.codepoint()).collect(),
                    plan.signature_schemes
                        .iter()
                        .map(|s| s.codepoint())
                        .collect(),
                )
            })
        }

        /// Whether a client can say `offered` and take every answer. Goes by the answer
        /// alone: each version with a suite, each group and each curve in it, each scheme.
        fn takes(&self, suites: &[u16], groups: &[u16], schemes: &[u16]) -> bool {
            let ecdsa = |s: &&u16| **s != PSS[0];
            if schemes.contains(&PSS[0]) && !self.pss {
                return false;
            }
            let new = !suites.contains(&NEW)
                || schemes.iter().filter(ecdsa).all(|s| {
                    let curve = if *s == P256 { 0x17 } else { 0x18 };
                    self.accepted.contains(&(curve, *s))
                });
            let mut curves = groups.iter().filter(|g| [0x17, 0x18].contains(*g));
            let old = !suites.contains(&ECDSA)
                || curves.all(|c| {
                    let mut listed = schemes.iter().filter(ecdsa);
                    listed.all(|s| self.accepted.contains(&(*c, *s)))
                });
            new && old
        }

        /// Whether each suite has a scheme and a key that a server can use with it.
        fn has_a_witness(suites: &[u16], groups: &[u16], schemes: &[u16]) -> bool {
            let ecdsa = schemes.contains(&P256) || schemes.contains(&P384);
            let curve = groups.contains(&0x17) || groups.contains(&0x18);
            let old_group = groups.iter().any(|g| !matches!(*g, 0x11ec | 0x11ed));
            !groups.is_empty()
                && suites.iter().all(|suite| match *suite {
                    ECDSA => ecdsa && curve,
                    RSA => schemes.contains(&PSS[0]) && old_group,
                    _ => !schemes.is_empty(),
                })
        }

        /// The best offer, found by trying all of them: the groups are given, TLS 1.3 comes
        /// first, then the number of suites, then that of schemes.
        fn best(&self) -> Option<Answer> {
            let subsets = |all: &[u16]| -> Vec<Vec<u16>> {
                let of = |bits: u32| {
                    let on = all.iter().enumerate().filter(|(i, _)| bits >> i & 1 == 1);
                    on.map(|(_, number)| *number).collect()
                };
                (0..1 << all.len()).map(of).collect()
            };
            type Rank = (bool, usize, usize);
            let mut best: Option<(Rank, Vec<u16>, Vec<u16>)> = None;
            for suites in subsets(&self.suites) {
                if suites.is_empty() || suites.contains(&NEW) && !self.tls13 {
                    continue;
                }
                for schemes in subsets(&[P256, P384, PSS[0]]) {
                    if !self.takes(&suites, &self.groups, &schemes)
                        || !Self::has_a_witness(&suites, &self.groups, &schemes)
                    {
                        continue;
                    }
                    // A scheme that no suite here can use is not offered.
                    let new = suites.contains(&NEW);
                    let useless = |s: &u16| match *s {
                        P256 | P384 => !new && !suites.contains(&ECDSA),
                        _ => !new && !suites.contains(&RSA),
                    };
                    if schemes.iter().any(useless) {
                        continue;
                    }
                    let rank = (
                        new,
                        // With TLS 1.3 its schemes count more than suites of TLS 1.2.
                        if new { schemes.len() } else { suites.len() },
                        if new { suites.len() } else { schemes.len() },
                    );
                    if best.as_ref().is_none_or(|(r, ..)| rank > *r) {
                        best = Some((rank, suites.clone(), schemes));
                    }
                }
            }
            let (_, suites, schemes) = best?;
            let (new, old) = (suites.contains(&NEW), suites.iter().any(|s| *s != NEW));
            let mut groups = self.groups.clone();
            groups.retain(|g| new || !matches!(*g, 0x11ec | 0x11ed));
            Some((Versions::from_flags(old, new)?, groups, suites, schemes))
        }
    }

    /// The planner finds the offer that trying all of them finds, for every set of
    /// ECDSA signatures, with RSA and without, every set of groups and of kinds of suites,
    /// and both ranges of versions. The search knows nothing but numbers of the wire.
    #[test]
    fn every_choice_of_a_server_is_acceptable() {
        let mut offers = [0, 0];
        for bits in 0..1_u32 << Question::BITS {
            let question = Question::new(bits);
            let answer = question.ask().ok();
            assert_eq!(answer, question.best(), "{question:?}");
            offers[usize::from(question.groups.contains(&0x11ed))] += usize::from(answer.is_some());
        }
        // Adding 0x11ed makes a new offer possible only with no other group,
        // TLS 1.3 and its suite, 28 usable signature sets and any old suites.
        assert_eq!(offers, [4172, 4172 + 28 * 4]);
    }

    /// A list for certificates cannot be empty, so there is none if nothing in a chain is
    /// permitted. The leaf can be pinned.
    #[test]
    fn nothing_permitted_in_chains_is_no_extension() {
        use super::super::codec::extension::certificate_schemes;
        let only = SignaturePolicy::empty().permit(Id::EcdsaP256Sha256);
        let refuse = IssuerPolicy::refuse_p256();
        let wanted = Wanted {
            versions: Versions::Tls13,
            groups: PUBLIC,
            suites: None,
            signatures: &only,
            issuers: &refuse,
        };
        let plan = Offer::new(&wanted, None).unwrap();
        assert_eq!(plan.signature_schemes, [SignatureScheme::numbered(P256)]);
        assert!(certificate_schemes(plan.advice.list()).is_none());
        let request = Request13::new(&only, &refuse);
        assert!(certificate_schemes(request.certificate_schemes.list()).is_none());
        assert!(certificate_schemes(Advice::new(plan.signature_schemes).list()).is_some());
    }

    /// Advice about authorities follows the rule for them, as far as one list can.
    #[test]
    fn refused_authorities_are_not_asked_for() {
        let has = |versions, issuers: &IssuerPolicy| {
            let wanted = Wanted {
                versions,
                groups: PUBLIC,
                suites: None,
                signatures: &SignaturePolicy::modern(),
                issuers,
            };
            let plan = Offer::new(&wanted, None).unwrap();
            plan.advice
                .list()
                .unwrap_or_default()
                .contains(&SignatureScheme::numbered(P256))
        };
        let refuse = IssuerPolicy::refuse_p256();
        assert!(!has(Versions::Tls13, &refuse));
        // SHA-256 with P-384, in TLS 1.2.
        assert!(has(Versions::Both, &refuse));
        for issuers in [
            IssuerPolicy::accept_p256(),
            IssuerPolicy::only_private_p256([crate::CertSha256::of_der(&[7; 32])]),
        ] {
            assert!(has(Versions::Tls13, &issuers));
        }
    }

    #[test]
    fn a_request_names_the_kinds_of_keys_that_can_answer() {
        let types = |policy: &SignaturePolicy| Request12::new(policy).certificate_types;
        assert_eq!(
            types(&SignaturePolicy::modern()),
            [SigKind::Rsa, SigKind::Ecdsa]
        );
        let one = |id| types(&SignaturePolicy::empty().permit(id));
        assert_eq!(one(Id::PssRsaeSha256), [SigKind::Rsa]);
        assert_eq!(one(Id::EcdsaP384Sha256), [SigKind::Ecdsa]);
    }

    /// PKCS#1 v1.5 signs chains, and in TLS 1.2 handshakes as well. In TLS 1.3 no handshake.
    #[test]
    fn signature_lists_have_distinct_scopes() {
        use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};
        let offer = |versions: &[_]| {
            let policy = crate::tls::ClientPolicy::public().versions(versions);
            policy.offer().unwrap()
        };
        let [new, old, both] = [&[TLSv1_3][..], &[TLSv1_2], &[TLSv1_2, TLSv1_3]].map(offer);
        let chain = new.advice.list().unwrap();
        assert_eq!(old.signature_schemes, both.signature_schemes);
        for scheme in [
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
        ] {
            assert!(!new.signature_schemes.contains(&scheme));
            assert!(both.signature_schemes.contains(&scheme));
            assert!(chain.contains(&scheme));
        }
        let long = SignatureScheme::RSA_PKCS1_SHA512;
        assert!(!both.signature_schemes.contains(&long));
        assert!(chain.contains(&long));
    }
}
