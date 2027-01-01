//! What an endpoint permits: a profile, and what a caller took away from it.
//!
//! The state is the permitted sets themselves and not a list of requests, so that a
//! narrowing has nothing to do but remove. What such a set comes to on the wire is
//! for [`plan`](super::plan) to say, and is not monotone: with less permitted, more can
//! sometimes be offered. So a plan that fails says nothing about a policy that is
//! narrowed further, and is never kept here. A set that is empty stays empty.
//!
//! Each role has a type of its own, so that nobody can write a server without an identity
//! or a first key share for one. The profile is no type parameter: every holder of a
//! configuration would have to carry it, for checks that `build` makes as well.

use super::config::ConfigError;
use super::groups::NamedGroup;
use super::identity::Identity;
use super::plan::{ServerPlan, Wanted};
use super::{ProtocolVersion, SupportedCipherSuite};
use crate::signature_registry::{SigKind, SignaturePolicy, SignatureScheme};
use crate::version::Versions;
use alloc::vec::Vec;
use straumr_crypto::ec::CurveId;
use straumr_pki::IssuerPolicy;

pub(super) mod groups;
pub use groups::PrivateExchange;

/// Authentication at both ends of a private connection, including issuers
/// and revocation evidence. ML-DSA includes the 44, 65 and 87 parameter sets.
///
/// For new trust anchors needed beyond 2028, choose [`Self::MlDsa`].
/// P-384 remains the default until composite signatures are interoperable,
/// no more time is left before a deadline that applies than it takes to replace
/// the keys and anchors in use, or credible published results put 384-bit curves
/// below about 120 bits of security.
/// See the [transition guide](https://github.com/folknor/straumr/blob/main/docs/crypto-transition.md#private-authentication).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateAuthentication {
    /// ECDSA on P-384, the private default.
    P384,
    /// Either family at each step of the path, for migration. This promises less than either
    /// alone: a P-384 issuer can vouch for a leaf with ML-DSA.
    P384OrMlDsa,
    /// Only ML-DSA, including the handshake signature.
    MlDsa,
}

impl PrivateAuthentication {
    pub(crate) fn signatures(self) -> SignaturePolicy {
        use crate::signature_registry::AlgorithmId;
        let base = match self {
            Self::P384 => return SignaturePolicy::private(),
            Self::P384OrMlDsa => SignaturePolicy::private(),
            Self::MlDsa => SignaturePolicy::empty(),
        };
        base.permit(AlgorithmId::MlDsa87)
            .permit(AlgorithmId::MlDsa65)
            .permit(AlgorithmId::MlDsa44)
    }
}

/// What a policy starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    PublicClient,
    PublicServer,
    /// The same for both roles.
    Private(PrivateExchange, PrivateAuthentication),
}

impl Profile {
    const PRIVATE: Self = Self::Private(
        PrivateExchange::Secp384r1MlKem1024,
        PrivateAuthentication::P384,
    );

    pub(crate) fn admit(self, setting: PolicySetting) -> Result<(), ConfigError> {
        use PolicySetting as S;
        let yes = match setting {
            S::Versions(version) => self.versions().each().contains(&version),
            S::CipherSuites(suite) => self.has_suite(suite),
            S::KeyExchangeGroups(group) | S::FirstShares(group) => self.groups().contains(&group),
            S::Issuers | S::UncheckedCertificates | S::UncheckedNames | S::ExtendedMasterSecret => {
                !self.is_private()
            }
        };
        if yes {
            Ok(())
        } else {
            Err(ConfigError::NotInProfile(setting))
        }
    }

    const fn is_private(self) -> bool {
        matches!(self, Self::Private(..))
    }

    const fn versions(self) -> Versions {
        match self {
            Self::PublicClient | Self::PublicServer => Versions::Both,
            Self::Private(..) => Versions::Tls13,
        }
    }

    /// Best first.
    const fn groups(self) -> &'static [NamedGroup] {
        match self {
            Self::PublicClient => &groups::CLIENT,
            Self::PublicServer => &groups::SERVER,
            Self::Private(exchange, _) => exchange.groups(),
        }
    }

    /// Every suite of its versions.
    fn has_suite(self, suite: SupportedCipherSuite) -> bool {
        self.versions().each().contains(&suite.params().version())
    }

    fn signatures(self) -> SignaturePolicy {
        match self {
            Self::PublicClient | Self::PublicServer => SignaturePolicy::modern(),
            Self::Private(_, auth) => auth.signatures(),
        }
    }
}

/// The setting that goes beyond the profile of a policy, in
/// [`ConfigError::NotInProfile`]. Those that are named after a method of [`ClientPolicy`]
/// are about [`ServerPolicy`] too, where it has the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicySetting {
    /// [`ClientPolicy::versions`] names a version that the profile does not have.
    Versions(ProtocolVersion),
    /// [`ClientPolicy::key_exchange_groups`] names a group that the profile does not
    /// have.
    KeyExchangeGroups(NamedGroup),
    /// [`ClientPolicy::cipher_suites`] names a suite that the profile does not have.
    CipherSuites(SupportedCipherSuite),
    /// [`ClientPolicy::first_shares`] names a group that a client with this policy
    /// would not share a key for by itself.
    FirstShares(NamedGroup),
    /// [`ClientPolicy::issuers`] accepts issuers with P-256 keys, which this policy
    /// refuses.
    Issuers,
    /// `require_extended_master_secret(false)`, which the private profile does without.
    ExtendedMasterSecret,
    /// `dangerously_accept_invalid_certificates`. The private profile authenticates every
    /// server.
    UncheckedCertificates,
    /// `dangerously_accept_invalid_hostnames`, likewise.
    UncheckedNames,
}

impl PolicySetting {
    pub(crate) const fn why_not(self) -> &'static str {
        match self {
            Self::Versions(_) => "a TLS version is not in the profile of the policy",
            Self::KeyExchangeGroups(_) => {
                "a key-exchange group is not in the profile of the policy"
            }
            Self::CipherSuites(_) => "a cipher suite is not in the profile of the policy",
            Self::FirstShares(_) => "a first key share is for a group not shared by default",
            Self::Issuers => "the policy refuses every P-256 issuer, and its issuer rule does not",
            Self::ExtendedMasterSecret => {
                "the private profile requires Extended Master Secret, and it is switched off"
            }
            Self::UncheckedCertificates => {
                "the private profile checks certificates, and that is switched off"
            }
            Self::UncheckedNames => {
                "the private profile checks server names, and that is switched off"
            }
        }
    }
}

/// What the policies of both roles are made of.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Requested {
    profile: Profile,
    versions: Versions,
    /// In the order of the profile.
    groups: Vec<NamedGroup>,
    /// `None` is every suite of the profile in the order that suits this CPU.
    suites: Option<Vec<SupportedCipherSuite>>,
    signatures: SignaturePolicy,
    /// `None` leaves it to [`Requested::chain_rules`]. The one part that can be
    /// replaced, so it is judged at the end and never when it is set.
    issuers: Option<IssuerPolicy>,
    /// In the order of the profile. `None` is what the final groups share by default,
    /// and `Some` stays that, even empty.
    // None uses the profile default. Some(empty) deliberately sends no shares.
    first_shares: Option<Vec<NamedGroup>>,
    /// The first thing that no later narrowing can put right.
    fault: Option<ConfigError>,
}

impl Requested {
    fn new(profile: Profile) -> Self {
        Self {
            profile,
            versions: profile.versions(),
            groups: profile.groups().to_vec(),
            suites: None,
            signatures: profile.signatures(),
            issuers: None,
            first_shares: None,
            fault: None,
        }
    }

    fn fail(&mut self, fault: ConfigError) {
        self.fault.get_or_insert(fault);
    }

    fn admit<T: Copy>(&mut self, only: &[T], setting: impl Fn(T) -> PolicySetting) {
        for &value in only {
            if let Err(error) = self.profile.admit(setting(value)) {
                self.fail(error);
                break;
            }
        }
    }

    fn versions(&mut self, only: &[ProtocolVersion]) {
        self.admit(only, PolicySetting::Versions);
        match self.versions.filter(|version| only.contains(&version)) {
            Some(left) => self.versions = left,
            None => self.fail(ConfigError::NoUsableVersions),
        }
    }

    /// For what is named, which has to be in the profile.
    fn groups(&mut self, only: &[NamedGroup]) {
        self.admit(only, PolicySetting::KeyExchangeGroups);
        self.keep_groups(|group| only.contains(&group));
    }

    /// For a rule, which says nothing about what the profile has.
    fn keep_groups(&mut self, keep: impl Fn(NamedGroup) -> bool) {
        self.groups.retain(|&group| keep(group));
        if self.groups.is_empty() {
            self.fail(ConfigError::NoUsableGroups);
        }
    }

    fn suites(&mut self, only: &[SupportedCipherSuite]) {
        self.admit(only, PolicySetting::CipherSuites);
        let mut left = Vec::with_capacity(only.len().min(SupportedCipherSuite::ALL.len()));
        for suite in only {
            let permitted = self.suites.as_ref().is_none_or(|all| all.contains(suite));
            if permitted && !left.contains(suite) {
                left.push(*suite);
            }
        }
        if left.is_empty() {
            self.fail(ConfigError::NoUsableCipherSuites);
        }
        self.suites = Some(left);
    }

    fn min_rsa_bits(&mut self, bits: u32) {
        // Without RSA there is nothing to take away.
        if self.signatures.has_rsa() {
            let floor = &mut self.signatures.min_rsa_bits;
            *floor = bits.max(*floor);
        }
    }

    fn without_p256_signatures(&mut self) {
        let signatures = core::mem::replace(&mut self.signatures, SignaturePolicy::empty());
        self.signatures = signatures.without_curve(CurveId::P256);
    }

    fn first_shares(&mut self, only: &[NamedGroup]) {
        let has = self.profile.groups();
        self.admit(only, PolicySetting::FirstShares);
        let before = self.first_shares.as_deref().unwrap_or(has);
        let left = before.iter().filter(|group| only.contains(group));
        self.first_shares = Some(left.copied().collect());
    }

    /// The rule for issuers. Where no signature with P-256 is permitted on a certificate,
    /// one that accepts such issuers would promise what cannot be.
    fn chain_rules(&self) -> Result<straumr_pki::ChainRules, ConfigError> {
        if self
            .issuers
            .as_ref()
            .is_some_and(|rule| !rule.refuses_p256_always())
        {
            self.profile.admit(PolicySetting::Issuers)?;
        }
        // A public profile may have narrowed its chain signatures further.
        straumr_pki::ChainRules::new(self.signatures.clone(), self.issuers.clone()).map_err(
            |error| {
                // ChainRules only checks issuers. PKI shares this error with the
                // CRL reader, which is never called in this operation.
                use straumr_pki::ConfigError as Pki;
                match error {
                    Pki::IssuerConflict | Pki::StapledCrl(_) | Pki::StapledCrlUndated => {
                        ConfigError::NotInProfile(PolicySetting::Issuers)
                    }
                }
            },
        )
    }

    /// The chosen shares are held against what the groups that are left share by default,
    /// whatever the versions. X25519 is fine if it is all there is.
    fn resolved_shares(&self) -> Result<Option<&[NamedGroup]>, ConfigError> {
        let Some(chosen) = &self.first_shares else {
            return Ok(None);
        };
        let by_default = groups::first_shares(&self.groups);
        if let Some(&bad) = chosen.iter().find(|group| !by_default.contains(group)) {
            return Err(ConfigError::NotInProfile(PolicySetting::FirstShares(bad)));
        }
        Ok(Some(chosen))
    }

    /// Works out what this comes to with `identity`. `plan` is the role's part.
    fn resolve<P>(
        &self,
        identity: Option<&Identity>,
        plan: impl FnOnce(&Wanted<'_>) -> Result<P, ConfigError>,
    ) -> Result<Resolved<P>, ConfigError> {
        if let Some(fault) = &self.fault {
            return Err(fault.clone());
        }
        let rules = self.chain_rules()?;
        let signing = SigningSchemes::new(identity, self.versions, &self.signatures);
        let versions = if let Some(id) = identity {
            Versions::from_flags(signing.tls12.is_some(), signing.tls13.is_some()).ok_or_else(
                || {
                    use super::IdentityRefusal;
                    let old = || id.exclusion(ProtocolVersion::TLSv1_2);
                    let new = || id.exclusion(ProtocolVersion::TLSv1_3);
                    ConfigError::IdentityNotPermitted(match self.versions {
                        Versions::Tls12 => IdentityRefusal::Tls12(old()),
                        Versions::Tls13 => IdentityRefusal::Tls13(new()),
                        Versions::Both => IdentityRefusal::Both {
                            tls12: old(),
                            tls13: new(),
                        },
                    })
                },
            )?
        } else {
            self.versions
        };
        // Not by the rule for issuers. That is about the anchors of whoever checks, and
        // nobody here knows those of the peer.
        if let Some(index) = identity.and_then(|id| id.forbidden_issuer(&self.signatures)) {
            return Err(ConfigError::IdentityIssuerNotPermitted { index });
        }
        let plan = plan(&Wanted {
            versions,
            groups: &self.groups,
            suites: self.suites.as_deref(),
            signatures: &self.signatures,
            issuers: rules.issuers(),
        })?;
        Ok(Resolved {
            plan,
            signing,
            rules,
        })
    }
}

/// The preferred scheme is always present. A capability belongs to one
/// certified identity, independent of which schemes the peer later offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Capability<T> {
    pub source: T,
    first: SignatureScheme,
    rest: Vec<SignatureScheme>,
}
impl<T> Capability<T> {
    pub(crate) fn new(source: T, schemes: Vec<SignatureScheme>) -> Option<Self> {
        let mut schemes = schemes.into_iter();
        Some(Self {
            source,
            first: schemes.next()?,
            rest: schemes.collect(),
        })
    }
    pub(crate) fn schemes(&self) -> impl Iterator<Item = SignatureScheme> + '_ {
        core::iter::once(self.first).chain(self.rest.iter().copied())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct SigningSchemes {
    pub tls12: Option<Capability<SigKind>>,
    pub tls13: Option<Capability<()>>,
}
impl SigningSchemes {
    pub(crate) fn new(
        identity: Option<&Identity>,
        versions: Versions,
        policy: &SignaturePolicy,
    ) -> Self {
        let Some(id) = identity else {
            return Self::default();
        };
        let list = |v| {
            if versions.each().contains(&v) {
                id.schemes(v, policy)
            } else {
                Vec::new()
            }
        };
        Self {
            tls12: id
                .sig_kind()
                .and_then(|kind| Capability::new(kind, list(ProtocolVersion::TLSv1_2))),
            tls13: Capability::new((), list(ProtocolVersion::TLSv1_3)),
        }
    }
}

/// What a policy comes to: what to say, and what to hold the peer to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolved<P> {
    pub plan: P,
    pub signing: SigningSchemes,
    pub rules: straumr_pki::ChainRules,
}

/// Which versions, key exchanges, cipher suites and signatures a TLS client permits.
///
/// It starts from a profile, [`public`](Self::public) or [`private`](Self::private), and
/// can only be narrowed. Narrowings add up, and what is permitted does not depend on their
/// order, but for [`issuers`](Self::issuers), where the last call counts. None of them
/// fails by itself. What cannot be used, or goes beyond the profile, is an error where the
/// policy is used, and the first one found is told.
///
/// [`ClientConfig::builder`](super::ClientConfig::builder) takes it, and
/// [`offer`](Self::offer) says what it comes to.
///
/// ```
/// use straumr_tls::tls::{ClientPolicy, NamedGroup, ProtocolVersion};
/// let offer = ClientPolicy::public().hybrid_only().offer().unwrap();
/// assert_eq!(offer.groups(), [NamedGroup::X25519MlKem768, NamedGroup::Secp384r1MlKem1024]);
/// // TLS 1.2 has no such group.
/// assert_eq!(offer.versions(), [ProtocolVersion::TLSv1_3]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPolicy(Requested);

impl ClientPolicy {
    /// For servers of others. It permits what real ones need, and prefers the best.
    ///
    /// - TLS 1.3 and 1.2, with every suite of this crate.
    /// - Key exchange with X25519MLKEM768, SecP384r1MLKEM1024, P-384, X25519 and P-256, best
    ///   first. The server decides, so this does not keep anybody from the last two. The first
    ///   hello has keys for X25519MLKEM768 and P-384.
    /// - Signatures as in [`SignaturePolicy::modern`]: RSA from 2048 bits, P-256 and
    ///   P-384, and on certificates P-521 too.
    /// - Issuers as in [`IssuerPolicy::default`].
    ///
    /// We keep standalone X25519 and P-256 for public servers that refused an
    /// offer without them, including github.com on 2026-12-31. To exclude them use
    /// [`no_256_bit_key_exchange`](Self::no_256_bit_key_exchange) or
    /// [`hybrid_only`](Self::hybrid_only). There is no wider profile, for mail servers either.
    pub fn public() -> Self {
        Self(Requested::new(Profile::PublicClient))
    }

    /// For servers of our own, which have to be set up for it: TLS 1.3, SecP384r1MLKEM1024 and
    /// P-384 certificates throughout, as in [`SignaturePolicy::private`].
    ///
    /// No key exchange and no signature rests on a 256-bit curve, nor the exchange on ML-KEM
    /// alone. A public server also supports this hybrid. For a server that has X25519MLKEM768
    /// and not this one, choose [`PrivateExchange::X25519MlKem768`] in [`private_with`](Self::private_with).
    pub fn private() -> Self {
        Self(Requested::new(Profile::PRIVATE))
    }

    /// Starts a TLS 1.3 private profile with one hybrid and an explicit
    /// authentication rule. Both ends must agree on the hybrid. There is no fallback.
    pub fn private_with(exchange: PrivateExchange, authentication: PrivateAuthentication) -> Self {
        Self(Requested::new(Profile::Private(exchange, authentication)))
    }

    /// Permits no other versions than these. One that the profile does not have is
    /// [`NotInProfile`](ConfigError::NotInProfile), and none left is
    /// [`NoUsableVersions`](ConfigError::NoUsableVersions).
    pub fn versions(mut self, only: &[ProtocolVersion]) -> Self {
        self.0.versions(only);
        self
    }

    /// The same as [`versions`](Self::versions) with TLS 1.3 alone.
    pub fn tls13_only(self) -> Self {
        self.versions(&[ProtocolVersion::TLSv1_3])
    }

    /// Permits no other groups than these. They keep the order of the profile, not that of
    /// `only`. One that the profile does not have is
    /// [`NotInProfile`](ConfigError::NotInProfile), and none left is
    /// [`NoUsableGroups`](ConfigError::NoUsableGroups).
    ///
    /// In TLS 1.2 the list also says which curves a server's key may be on. A client without
    /// P-256 there cannot reach a server that has only a P-256 certificate.
    pub fn key_exchange_groups(mut self, only: &[NamedGroup]) -> Self {
        self.0.groups(only);
        self
    }

    /// Permits hybrid groups alone, which rest on ML-KEM too. TLS 1.2 has none and is off.
    pub fn hybrid_only(mut self) -> Self {
        self.0.keep_groups(NamedGroup::is_hybrid);
        self
    }

    /// Permits no key exchange that rests on a 256-bit curve alone: neither X25519 nor
    /// P-256. A hybrid with X25519 stays. With HTTP/2 and TLS 1.2, P-384 takes
    /// the place of P-256 in departure from RFC 9113 section 9.2.2.
    pub fn no_256_bit_key_exchange(mut self) -> Self {
        self.0.keep_groups(|group| !group.is_256_bit_curve());
        self
    }

    /// Permits no signature by a P-256 key, in the handshake or on a certificate, a CRL or
    /// an OCSP response. The rule for issuers is then
    /// [`IssuerPolicy::refuse_p256`], and one that is less strict fails.
    ///
    /// As long as P-256 is among the groups, a server of TLS 1.2 could not be told, so
    /// there no suite with ECDSA is offered, and TLS 1.2 is off if RSA is excluded as well.
    /// With [`no_256_bit_key_exchange`](Self::no_256_bit_key_exchange) besides, those
    /// suites are possible again, for P-384.
    pub fn no_256_bit_authentication(mut self) -> Self {
        self.0.without_p256_signatures();
        self
    }

    /// Permits no other suites than these, and prefers them in this order. If called again,
    /// the last call gives the order. A version without a suite is off. A suite that the
    /// profile does not have is [`NotInProfile`](ConfigError::NotInProfile), and none left
    /// is [`NoUsableCipherSuites`](ConfigError::NoUsableCipherSuites).
    pub fn cipher_suites(mut self, only: &[SupportedCipherSuite]) -> Self {
        self.0.suites(only);
        self
    }

    /// Permits no RSA keys below this size, on servers and on certificates. The highest call
    /// counts, and the profile's own 2048 bits stay. Above
    /// [`SignaturePolicy::MAX_RSA_BITS`] no RSA is left. The private profile has none.
    ///
    /// The size cannot be said on the wire. It is checked on the keys that the server sends.
    pub fn min_rsa_bits(mut self, bits: u32) -> Self {
        self.0.min_rsa_bits(bits);
        self
    }

    /// Decides which keys the issuers of the server's certificate may have, in place of an
    /// earlier call. In the public profile this can go either way. Where P-256 is not
    /// permitted on certificates at all, only a rule without exceptions is possible.
    pub fn issuers(mut self, rule: IssuerPolicy) -> Self {
        self.0.issuers = Some(rule);
        self
    }

    /// Shares a key in the first hello for no other groups than these. With none, every
    /// server of TLS 1.3 has to ask for one, which costs a round trip.
    ///
    /// By default these are the first permitted hybrid and P-384 if permitted, or the
    /// first group if none of those are. Any other is
    /// [`NotInProfile`](ConfigError::NotInProfile): a server may take whatever share it gets,
    /// so one for X25519 would invite it to use that where it could do better. This is judged
    /// for all calls together, by the groups that are permitted in the end.
    /// Setting this requires TLS 1.3 in the resulting offer.
    pub fn first_shares(mut self, only: &[NamedGroup]) -> Self {
        self.0.first_shares(only);
        self
    }

    /// What a client with this policy offers, or why it cannot offer anything.
    ///
    /// It is as much as can be offered so that every answer to it is permitted, as far as
    /// the wire has words for that. TLS 1.3 comes first if both versions do not fit.
    ///
    /// [`ClientConfig::offer`](super::ClientConfig::offer) has what a configuration makes of
    /// it: an identity can turn a version off.
    pub fn offer(&self) -> Result<Offer, ConfigError> {
        self.resolve(None).map(|resolved| resolved.plan)
    }

    pub(crate) fn resolve(
        &self,
        identity: Option<&Identity>,
    ) -> Result<Resolved<Offer>, ConfigError> {
        let shares = self.0.resolved_shares();
        self.0
            .resolve(identity, |wanted| Offer::new(wanted, shares?))
    }

    pub(crate) fn profile(&self) -> Profile {
        self.0.profile
    }
    pub(crate) fn is_private(&self) -> bool {
        self.0.profile.is_private()
    }
}

/// [`ClientPolicy::public`].
impl Default for ClientPolicy {
    fn default() -> Self {
        Self::public()
    }
}

/// Which versions, key exchanges, cipher suites and signatures a TLS server permits.
///
/// It is narrowed like a [`ClientPolicy`], with the same rules and errors. The profiles
/// differ in what they have. The signatures are those of client certificates, and the server
/// itself signs with nothing else.
///
/// [`ServerConfig::builder`](super::ServerConfig::builder) takes it, with the identity of the
/// server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerPolicy {
    requested: Requested,
    follow_client: bool,
}

impl ServerPolicy {
    fn new(profile: Profile) -> Self {
        Self {
            requested: Requested::new(profile),
            follow_client: false,
        }
    }

    /// For clients of others.
    ///
    /// - TLS 1.3 and 1.2, with every suite of this crate.
    /// - Key exchange with X25519MLKEM768, SecP384r1MLKEM1024 and P-384. The server decides: it
    ///   takes the first that the client has, and asks for a key share if there is none for
    ///   it. A client limited to standalone X25519 and P-256 is refused in both versions.
    ///   That is on purpose, and in TLS 1.3 departs from RFC 9846 section 9.1.
    /// - Signatures as in [`SignaturePolicy::modern`], so its own key can be RSA from 2048
    ///   bits, P-256 or P-384.
    pub fn public() -> Self {
        Self::new(Profile::PublicServer)
    }

    /// For clients of our own: TLS 1.3, SecP384r1MLKEM1024 and P-384 certificates. Its own leaf
    /// has to have such a key too, and so do the issuers that its chain shows. A client with
    /// [`ClientPolicy::private`] wants that of every issuer on the path to an anchor of its
    /// own, and only a leaf that it trusts as itself has none. The issuers of such a leaf
    /// need not be sent.
    ///
    /// A public client sends this share on retry. For clients that have
    /// X25519MLKEM768 and not this one, choose [`PrivateExchange::X25519MlKem768`] in
    /// [`private_with`](Self::private_with).
    pub fn private() -> Self {
        Self::new(Profile::PRIVATE)
    }

    /// Starts a TLS 1.3 private profile with one hybrid and an explicit
    /// authentication rule. Both ends must agree on the hybrid. There is no fallback.
    pub fn private_with(exchange: PrivateExchange, authentication: PrivateAuthentication) -> Self {
        Self::new(Profile::Private(exchange, authentication))
    }

    /// See [`ClientPolicy::versions`].
    pub fn versions(mut self, only: &[ProtocolVersion]) -> Self {
        self.requested.versions(only);
        self
    }

    /// The same as [`versions`](Self::versions) with TLS 1.3 alone.
    pub fn tls13_only(self) -> Self {
        self.versions(&[ProtocolVersion::TLSv1_3])
    }

    /// Permits no other groups than these, which keep the order of the profile. See
    /// [`ClientPolicy::key_exchange_groups`]. They say nothing about certificates here: in
    /// TLS 1.2 the list of the client does.
    pub fn key_exchange_groups(mut self, only: &[NamedGroup]) -> Self {
        self.requested.groups(only);
        self
    }

    /// See [`ClientPolicy::hybrid_only`].
    pub fn hybrid_only(mut self) -> Self {
        self.requested.keep_groups(NamedGroup::is_hybrid);
        self
    }

    /// See [`ClientPolicy::no_256_bit_key_exchange`]. No profile of a server has such a group,
    /// so this removes nothing.
    pub fn no_256_bit_key_exchange(mut self) -> Self {
        self.requested
            .keep_groups(|group| !group.is_256_bit_curve());
        self
    }

    /// Permits no signature by a P-256 key, neither of clients nor of the server itself. See
    /// [`ClientPolicy::no_256_bit_authentication`].
    pub fn no_256_bit_authentication(mut self) -> Self {
        self.requested.without_p256_signatures();
        self
    }

    /// Permits no other suites than these, and prefers them in this order. See
    /// [`ClientPolicy::cipher_suites`]. In TLS 1.2 only those of the kind of the server's key
    /// are of use, and with none of them that version is off.
    pub fn cipher_suites(mut self, only: &[SupportedCipherSuite]) -> Self {
        self.requested.suites(only);
        self
    }

    /// Takes the first suite of the client's list that is permitted, not the first of
    /// its own.
    pub fn follow_client_cipher_order(mut self) -> Self {
        self.follow_client = true;
        self
    }

    /// Permits no RSA keys below this size, of clients, of their issuers and of the server
    /// itself. See [`ClientPolicy::min_rsa_bits`].
    pub fn min_rsa_bits(mut self, bits: u32) -> Self {
        self.requested.min_rsa_bits(bits);
        self
    }

    /// Decides which keys the issuers of client certificates may have. See
    /// [`ClientPolicy::issuers`].
    pub fn issuers(mut self, rule: IssuerPolicy) -> Self {
        self.requested.issuers = Some(rule);
        self
    }

    pub(crate) fn resolve(&self, identity: &Identity) -> Result<Resolved<ServerPlan>, ConfigError> {
        let kind = identity.sig_kind();
        self.requested
            .resolve(Some(identity), |wanted| ServerPlan::new(wanted, kind))
    }

    pub(crate) fn profile(&self) -> Profile {
        self.requested.profile
    }
    pub(crate) fn is_private(&self) -> bool {
        self.requested.profile.is_private()
    }

    pub(crate) fn follows_client_order(&self) -> bool {
        self.follow_client
    }
}

/// [`ServerPolicy::public`].
impl Default for ServerPolicy {
    fn default() -> Self {
        Self::public()
    }
}

/// What no profile has, for tests of what either end does with such a peer.
#[cfg(test)]
mod widened {
    use super::{ClientPolicy, NamedGroup, ServerPolicy, SignaturePolicy};

    impl ClientPolicy {
        pub(crate) fn with_signatures(mut self, signatures: SignaturePolicy) -> Self {
            self.0.signatures = signatures;
            self
        }
        /// In this order.
        pub(crate) fn with_groups(mut self, groups: &[NamedGroup]) -> Self {
            self.0.groups = groups.to_vec();
            self
        }
        pub(crate) fn with_rsa_from(self, bits: u32) -> Self {
            self.with_signatures(SignaturePolicy::modern().with_min_rsa_bits(bits))
        }
    }

    impl ServerPolicy {
        pub(crate) fn with_signatures(mut self, signatures: SignaturePolicy) -> Self {
            self.requested.signatures = signatures;
            self
        }
        /// In this order.
        pub(crate) fn with_groups(mut self, groups: &[NamedGroup]) -> Self {
            self.requested.groups = groups.to_vec();
            self
        }
        pub(crate) fn with_rsa_from(self, bits: u32) -> Self {
            self.with_signatures(SignaturePolicy::modern().with_min_rsa_bits(bits))
        }
    }
}

/// What the first ClientHello of a client offers. Lists are in the order they are sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offer {
    pub(crate) versions: Versions,
    /// `supported_groups`.
    pub(crate) groups: super::plan::Groups,
    /// The groups that `key_share` has a key for. Without TLS 1.3 there is no such
    /// extension.
    pub first_shares: Vec<NamedGroup>,
    /// The suites of all versions.
    pub cipher_suites: Vec<SupportedCipherSuite>,
    /// `signature_algorithms`: what the server may sign the handshake with. In TLS 1.2 an
    /// ECDSA one is for any signing curve in `groups`, and of use only if there is a suite
    /// with ECDSA.
    pub signature_schemes: Vec<SignatureScheme>,
    pub(crate) advice: super::plan::Advice,
}
impl Offer {
    /// The supported groups in wire order, across all offered versions.
    pub fn groups(&self) -> &[NamedGroup] {
        self.groups.offered()
    }

    /// Protocol versions, best first.
    pub fn versions(&self) -> &[ProtocolVersion] {
        self.versions.each()
    }
    /// Certificate signature advice, absent when the extension is omitted.
    pub fn certificate_schemes(&self) -> Option<&[SignatureScheme]> {
        self.advice.list()
    }
}

#[cfg(test)]
mod tests;
