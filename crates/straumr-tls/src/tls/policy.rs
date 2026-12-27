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

use super::codec::SignatureScheme;
use super::config::{ConfigError, Versions};
use super::groups::{self, NamedGroup, PrivateExchange};
use super::identity::Identity;
use super::pki::IssuerPolicy;
use super::plan::{ClientPlan, ServerPlan, Wanted};
use super::{ProtocolVersion, SupportedCipherSuite};
use crate::signature_registry::{SignaturePolicy, Use};
use alloc::vec::Vec;
use straumr_crypto::ec::CurveId;

/// Authentication at both ends of a private connection, including issuers
/// and revocation evidence. ML-DSA includes the 44, 65 and 87 parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateAuthentication {
    /// ECDSA on P-384, the private default.
    P384,
    /// Either family at each step of the path, for migration.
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
enum Profile {
    PublicClient,
    PublicServer,
    /// The same for both roles.
    Private(PrivateExchange, PrivateAuthentication),
}

impl Profile {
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
            Self::PublicClient => &NamedGroup::CLIENT,
            Self::PublicServer => &NamedGroup::SERVER,
            Self::Private(exchange, _) => exchange.groups(),
        }
    }

    /// Every suite of its versions.
    fn has_suite(self, suite: SupportedCipherSuite) -> bool {
        self.versions().each().contains(&suite.version())
    }

    const fn has_rsa(self) -> bool {
        match self {
            Self::PublicClient | Self::PublicServer => true,
            Self::Private(..) => false,
        }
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
    Versions,
    /// [`ClientPolicy::key_exchange_groups`] names a group that the profile does not
    /// have.
    KeyExchangeGroups,
    /// [`ClientPolicy::cipher_suites`] names a suite that the profile does not have.
    CipherSuites,
    /// [`ClientPolicy::first_shares`] names a group that a client with this policy
    /// would not share a key for by itself.
    FirstShares,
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
            Self::Versions => "a TLS version is not in the profile of the policy",
            Self::KeyExchangeGroups => "a key-exchange group is not in the profile of the policy",
            Self::CipherSuites => "a cipher suite is not in the profile of the policy",
            Self::FirstShares => "a first key share is for a group not shared by default",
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
    /// `None` leaves it to [`Requested::resolved_issuers`]. The one part that can be
    /// replaced, so it is judged at the end and never when it is set.
    issuers: Option<IssuerPolicy>,
    /// In the order of the profile. `None` is what the final groups share by default,
    /// and `Some` stays that, even empty.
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

    fn beyond(&mut self, setting: PolicySetting) {
        self.fail(ConfigError::NotInProfile(setting));
    }

    fn versions(&mut self, only: &[ProtocolVersion]) {
        let has = self.profile.versions().each();
        if only.iter().any(|version| !has.contains(version)) {
            self.beyond(PolicySetting::Versions);
        }
        match self.versions.filter(|version| only.contains(&version)) {
            Some(left) => self.versions = left,
            None => self.fail(ConfigError::NoUsableVersions),
        }
    }

    /// For what is named, which has to be in the profile.
    fn groups(&mut self, only: &[NamedGroup]) {
        let has = self.profile.groups();
        if only.iter().any(|group| !has.contains(group)) {
            self.beyond(PolicySetting::KeyExchangeGroups);
        }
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
        if only.iter().any(|&suite| !self.profile.has_suite(suite)) {
            self.beyond(PolicySetting::CipherSuites);
        }
        let mut left = Vec::with_capacity(only.len());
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
        if self.profile.has_rsa() {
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
        if only.iter().any(|group| !has.contains(group)) {
            self.beyond(PolicySetting::FirstShares);
        }
        let before = self.first_shares.as_deref().unwrap_or(has);
        let left = before.iter().filter(|group| only.contains(group));
        self.first_shares = Some(left.copied().collect());
    }

    /// The rule for issuers. Where no signature with P-256 is permitted on a certificate,
    /// one that accepts such issuers would promise what cannot be.
    fn resolved_issuers(&self) -> Result<IssuerPolicy, ConfigError> {
        let p256 = self.signatures.permits_curve(Use::Chain, CurveId::P256);
        match &self.issuers {
            None if p256 => Ok(IssuerPolicy::default()),
            None => Ok(IssuerPolicy::refuse_p256()),
            Some(rule) if p256 || rule.refuses_p256_always() => Ok(rule.clone()),
            Some(_) => Err(ConfigError::NotInProfile(PolicySetting::Issuers)),
        }
    }

    /// The chosen shares are held against what the groups that are left share by default,
    /// whatever the versions. X25519 is fine if it is all there is.
    fn resolved_shares(&self) -> Result<Option<&[NamedGroup]>, ConfigError> {
        let Some(chosen) = &self.first_shares else {
            return Ok(None);
        };
        let by_default = groups::first_shares(&self.groups);
        if chosen.iter().all(|group| by_default.contains(group)) {
            Ok(Some(chosen))
        } else {
            Err(ConfigError::NotInProfile(PolicySetting::FirstShares))
        }
    }

    /// The versions in which `identity` can sign with something that is permitted. Asked of
    /// all that are requested, whatever their suites and groups come to: only then is it the
    /// identity that is not permitted.
    fn versions_for(&self, identity: Option<&Identity>) -> Result<Versions, ConfigError> {
        let Some(identity) = identity else {
            return Ok(self.versions);
        };
        let signs = |version| !identity.schemes(version, &self.signatures).is_empty();
        self.versions
            .filter(signs)
            .ok_or(ConfigError::IdentityNotPermitted)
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
        let issuers = self.resolved_issuers()?;
        let versions = self.versions_for(identity)?;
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
            issuers: &issuers,
        })?;
        Ok(Resolved {
            plan,
            signatures: self.signatures.clone(),
            issuers,
        })
    }
}

/// What a policy comes to: what to say, and what to hold the peer to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolved<P> {
    pub plan: P,
    pub signatures: SignaturePolicy,
    pub issuers: IssuerPolicy,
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
/// assert_eq!(offer.groups, [NamedGroup::X25519MlKem768]);
/// // TLS 1.2 has no such group.
/// assert_eq!(offer.versions, [ProtocolVersion::TLSv1_3]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPolicy(Requested);

impl ClientPolicy {
    /// For servers of others. It permits what real ones need, and prefers the best.
    ///
    /// - TLS 1.3 and 1.2, with every suite of this crate.
    /// - Key exchange with X25519MLKEM768, P-384, X25519 and P-256, best first. The server
    ///   decides, so this does not keep anybody from the last two. The first hello has keys
    ///   for the first two.
    /// - Signatures as in [`SignaturePolicy::modern`]: RSA from 2048 bits, P-256 and
    ///   P-384, and on certificates P-521 too.
    /// - Issuers as in [`IssuerPolicy::default`].
    pub fn public() -> Self {
        Self(Requested::new(Profile::PublicClient))
    }

    /// For servers of our own, which have to be set up for it: TLS 1.3, X25519MLKEM768 and
    /// P-384 certificates throughout, as in [`SignaturePolicy::private`].
    ///
    /// No key exchange and no signature rests on a 256-bit curve alone.
    pub fn private() -> Self {
        Self::private_with(PrivateExchange::X25519MlKem768, PrivateAuthentication::P384)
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
    /// P-256. A hybrid with X25519 stays.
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
    /// By default these are the hybrids and P-384 as far as they are permitted, or the
    /// first group if none of those are. Any other is
    /// [`NotInProfile`](ConfigError::NotInProfile): a server may take whatever share it gets,
    /// so one for X25519 would invite it to use that where it could do better. This is judged
    /// for all calls together, by the groups that are permitted in the end.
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
        self.resolve(None).map(|resolved| Offer::of(&resolved.plan))
    }

    pub(crate) fn resolve(
        &self,
        identity: Option<&Identity>,
    ) -> Result<Resolved<ClientPlan>, ConfigError> {
        let shares = self.0.resolved_shares();
        self.0
            .resolve(identity, |wanted| ClientPlan::new(wanted, shares?))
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
    /// - Key exchange with X25519MLKEM768, P-384 and X25519. The server decides: it takes the
    ///   first that the client has, and asks for a key share if there is none for it. A
    ///   client that has only P-256 is refused.
    /// - Signatures as in [`SignaturePolicy::modern`], so its own key can be RSA from 2048
    ///   bits, P-256 or P-384.
    pub fn public() -> Self {
        Self::new(Profile::PublicServer)
    }

    /// For clients of our own: TLS 1.3, X25519MLKEM768 and P-384 certificates. Its own leaf
    /// has to have such a key too, and so do the issuers that its chain shows. A client with
    /// [`ClientPolicy::private`] wants that of every issuer on the path to an anchor of its
    /// own, and only a leaf that it trusts as itself has none. The issuers of such a leaf
    /// need not be sent.
    pub fn private() -> Self {
        Self::private_with(PrivateExchange::X25519MlKem768, PrivateAuthentication::P384)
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

    /// See [`ClientPolicy::no_256_bit_key_exchange`].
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
    use super::{
        ClientPolicy, NamedGroup, ProtocolVersion, Requested, ServerPolicy, SignaturePolicy,
    };

    impl Requested {
        fn between(&mut self, lowest: ProtocolVersion, highest: ProtocolVersion) {
            if lowest == highest {
                self.versions(&[lowest]);
            }
        }
    }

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
        pub(crate) fn between(mut self, low: ProtocolVersion, high: ProtocolVersion) -> Self {
            self.0.between(low, high);
            self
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
        pub(crate) fn between(mut self, low: ProtocolVersion, high: ProtocolVersion) -> Self {
            self.requested.between(low, high);
            self
        }
    }
}

/// What the first ClientHello of a client offers. Lists are in the order they are sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offer {
    /// Best first.
    pub versions: Vec<ProtocolVersion>,
    /// `supported_groups`.
    pub groups: Vec<NamedGroup>,
    /// The groups that `key_share` has a key for. Without TLS 1.3 there is no such
    /// extension.
    pub first_shares: Vec<NamedGroup>,
    /// The suites of all versions.
    pub cipher_suites: Vec<SupportedCipherSuite>,
    /// `signature_algorithms`: what the server may sign the handshake with. In TLS 1.2 an
    /// ECDSA one is for any signing curve in `groups`, and of use only if there is a suite
    /// with ECDSA.
    pub signature_schemes: Vec<SignatureScheme>,
    /// `signature_algorithms_cert`: what is accepted on certificates. This is advice, and
    /// cannot say everything. `None` if there is no such extension.
    pub certificate_schemes: Option<Vec<SignatureScheme>>,
}

impl Offer {
    pub(crate) fn of(plan: &ClientPlan) -> Self {
        let certificates = &plan.certificate_schemes;
        Self {
            versions: plan.versions.each().to_vec(),
            groups: plan.groups.clone(),
            first_shares: plan.shares.clone(),
            cipher_suites: plan.suites.clone(),
            signature_schemes: plan.schemes.clone(),
            certificate_schemes: (!certificates.is_empty()).then(|| certificates.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NamedGroup::{Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519, X25519MlKem768};
    use super::ProtocolVersion::{TLSv1_2, TLSv1_3};
    use super::SupportedCipherSuite as Suite;
    use super::*;
    use crate::signature_registry::AlgorithmId;
    use alloc::collections::BTreeMap;
    use alloc::vec;

    const fn beyond(setting: PolicySetting) -> ConfigError {
        ConfigError::NotInProfile(setting)
    }

    fn numbers<T: Copy>(list: &[T], number: impl Fn(T) -> u16) -> Vec<u16> {
        list.iter().map(|&item| number(item)).collect()
    }

    fn sorted(mut list: Vec<u16>) -> Vec<u16> {
        list.sort_unstable();
        list
    }

    /// An offer in numbers of the wire: versions, groups, shares, suites, schemes and
    /// schemes for certificates.
    type Numbers = (
        Vec<u16>,
        Vec<u16>,
        Vec<u16>,
        Vec<u16>,
        Vec<u16>,
        Option<Vec<u16>>,
    );

    fn in_numbers(offer: &Offer) -> Numbers {
        (
            numbers(&offer.versions, ProtocolVersion::as_u16),
            numbers(&offer.groups, NamedGroup::codepoint),
            numbers(&offer.first_shares, NamedGroup::codepoint),
            numbers(&offer.cipher_suites, Suite::codepoint),
            numbers(&offer.signature_schemes, |s| s.0),
            offer
                .certificate_schemes
                .as_ref()
                .map(|list| numbers(list, |s| s.0)),
        )
    }

    const PSS: [u16; 6] = [0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b];

    /// The order of the suites is that of this CPU.
    #[test]
    fn the_exact_offer_of_each_profile() {
        let of = |policy: ClientPolicy| {
            let mut offer = in_numbers(&policy.offer().unwrap());
            offer.3 = sorted(offer.3);
            offer
        };
        let old = [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9];
        assert_eq!(
            of(ClientPolicy::public()),
            (
                vec![0x0304, 0x0303],
                vec![0x11ec, 0x18, 0x1d, 0x17],
                vec![0x11ec, 0x18],
                [&[0x1301, 0x1302, 0x1303], &old[..]].concat(),
                [&[0x0403, 0x0503], &PSS[..], &[0x0401, 0x0501]].concat(),
                Some(
                    [
                        &[0x0403, 0x0503, 0x0603],
                        &PSS[..],
                        &[0x0401, 0x0501, 0x0601]
                    ]
                    .concat()
                ),
            )
        );
        assert_eq!(
            of(ClientPolicy::private()),
            (
                vec![0x0304],
                vec![0x11ec],
                vec![0x11ec],
                vec![0x1301, 0x1302, 0x1303],
                vec![0x0503],
                Some(vec![0x0503]),
            )
        );
        let mut expected = of(ClientPolicy::private());
        expected.1 = vec![0x11ed];
        expected.2 = vec![0x11ed];
        assert_eq!(
            of(ClientPolicy::private_with(
                PrivateExchange::Secp384r1MlKem1024,
                PrivateAuthentication::P384
            )),
            expected
        );
        assert_eq!(ClientPolicy::default(), ClientPolicy::public());
    }

    /// The default offer did not change when it became a policy.
    #[test]
    fn the_public_profile_is_what_a_configuration_offers_by_default() {
        let config = crate::tls::ClientConfig::builder(
            ClientPolicy::default(),
            crate::tls::Trust::in_a_stranger(),
        );
        let config = config.build().unwrap();
        assert_eq!(*config.offer(), ClientPolicy::public().offer().unwrap());
        // The order of the suites goes by the CPU, TLS 1.3 first, and by nothing else.
        let suites = [TLSv1_3, TLSv1_2].into_iter();
        let suites = suites.flat_map(crate::tls::crypto::default_suites);
        let suites: Vec<_> = suites.map(|suite| suite.id).collect();
        assert_eq!(config.offer().cipher_suites, suites);
    }

    /// The hello that the engine of `plan` sends, read again.
    fn sent(plan: ClientPlan) -> Numbers {
        use crate::tls::HandshakeMessage;
        use crate::tls::codec::{ClientHello, ExtensionType as Ext, extension as ext};
        use crate::tls::conn::{
            ClientConfig, ClientConfig12, ClientConnection, ClientConnection12,
        };
        let common = alloc::sync::Arc::new(crate::tls::opts::ClientCommon::default());
        let mut rng = crate::test_util::drbg(b"offer", b"n");
        let record = if plan.versions == Versions::Tls12 {
            let config = ClientConfig12::new(common, plan);
            ClientConnection12::new(config, None, &mut rng)
                .unwrap()
                .write_tls()
        } else {
            let config = ClientConfig::new(common, plan);
            ClientConnection::new(config, None, &mut rng)
                .unwrap()
                .write_tls()
        };
        let hello = ClientHello::decode(&record[9..]).unwrap();
        let find = |ty| ext::find(&hello.extensions, ty);
        let schemes = |ty| {
            let list = HandshakeMessage::ClientHello.extension(ty);
            find(ty).map(|body| {
                numbers(&ext::parse_signature_algorithms(body, list).unwrap(), |s| {
                    s.0
                })
            })
        };
        let groups = find(Ext::SUPPORTED_GROUPS).unwrap();
        (
            // One byte for the length. TLS 1.2 alone has no such extension.
            find(Ext::SUPPORTED_VERSIONS).map_or_else(
                || vec![hello.legacy_version],
                |body| {
                    let pairs = body[1..].chunks(2);
                    pairs.map(|v| u16::from_be_bytes([v[0], v[1]])).collect()
                },
            ),
            numbers(
                &ext::parse_supported_groups(groups, HandshakeMessage::ClientHello).unwrap(),
                |g| g.0,
            ),
            find(Ext::KEY_SHARE).map_or_else(Vec::new, |body| {
                let shares = ext::parse_client_key_shares(body).unwrap();
                shares.iter().map(|(group, _)| group.0).collect()
            }),
            numbers(&hello.cipher_suites, |s| s.0),
            schemes(Ext::SIGNATURE_ALGORITHMS).unwrap(),
            schemes(Ext::SIGNATURE_ALGORITHMS_CERT),
        )
    }

    #[test]
    fn an_offer_is_what_the_hello_says() {
        let public = ClientPolicy::public;
        for policy in [
            public(),
            public().versions(&[TLSv1_2]),
            public().tls13_only().first_shares(&[]),
            public().hybrid_only(),
            public().no_256_bit_authentication(),
            public()
                .no_256_bit_authentication()
                .no_256_bit_key_exchange(),
            public()
                .versions(&[TLSv1_2])
                .key_exchange_groups(&[Secp384r1])
                .cipher_suites(&[
                    Suite::EcdheEcdsaAes256GcmSha384,
                    Suite::EcdheEcdsaAes128GcmSha256,
                ]),
            public().tls13_only().issuers(IssuerPolicy::refuse_p256()),
            ClientPolicy::private(),
            ClientPolicy::private_with(
                PrivateExchange::Secp384r1MlKem1024,
                PrivateAuthentication::P384,
            ),
            ClientPolicy::private_with(
                PrivateExchange::X25519MlKem768,
                PrivateAuthentication::P384OrMlDsa,
            ),
            ClientPolicy::private_with(
                PrivateExchange::X25519MlKem768,
                PrivateAuthentication::MlDsa,
            ),
            ClientPolicy::private_with(
                PrivateExchange::Secp384r1MlKem1024,
                PrivateAuthentication::P384OrMlDsa,
            ),
            ClientPolicy::private_with(
                PrivateExchange::Secp384r1MlKem1024,
                PrivateAuthentication::MlDsa,
            ),
        ] {
            let offer = in_numbers(&policy.offer().unwrap());
            assert_eq!(
                sent(policy.resolve(None).unwrap().plan),
                offer,
                "{policy:?}"
            );
        }
    }

    /// What one call leaves, in numbers of the wire. `None` takes nothing away.
    #[derive(Clone, Copy, Default)]
    struct Leaves {
        versions: Option<&'static [u16]>,
        groups: Option<&'static [u16]>,
        shares: Option<&'static [u16]>,
        suites: Option<&'static [u16]>,
        /// A rule, which names nothing that the profile would have to have.
        rule: bool,
        no_p256: bool,
        rsa_bits: u32,
    }

    type Call = (fn(ClientPolicy) -> ClientPolicy, Leaves);

    fn calls() -> Vec<Call> {
        const OLD: &[u16] = &[0x0303];
        const NEW: &[u16] = &[0x0304];
        let none = Leaves::default();
        let versions = |v| Leaves {
            versions: Some(v),
            ..none
        };
        let groups = |g, rule| Leaves {
            groups: Some(g),
            rule,
            ..none
        };
        let suites = |s| Leaves {
            suites: Some(s),
            ..none
        };
        vec![
            (|p| p.versions(&[TLSv1_2]), versions(OLD)),
            (|p| p.versions(&[TLSv1_3, TLSv1_3]), versions(NEW)),
            (
                |p| p.versions(&[TLSv1_2, TLSv1_3]),
                versions(&[0x0303, 0x0304]),
            ),
            (ClientPolicy::tls13_only, versions(NEW)),
            (
                |p| p.key_exchange_groups(&[Secp256r1, Secp384r1]),
                groups(&[0x17, 0x18], false),
            ),
            (
                |p| p.key_exchange_groups(&[X25519, X25519MlKem768]),
                groups(&[0x1d, 0x11ec], false),
            ),
            (|p| p.key_exchange_groups(&[X25519]), groups(&[0x1d], false)),
            (
                |p| p.key_exchange_groups(&[Secp384r1MlKem1024]),
                groups(&[0x11ed], false),
            ),
            (ClientPolicy::hybrid_only, groups(&[0x11ec, 0x11ed], true)),
            (
                ClientPolicy::no_256_bit_key_exchange,
                groups(&[0x11ec, 0x11ed, 0x18], true),
            ),
            (
                ClientPolicy::no_256_bit_authentication,
                Leaves {
                    no_p256: true,
                    ..none
                },
            ),
            (
                |p| {
                    p.cipher_suites(&[
                        Suite::Aes256GcmSha384,
                        Suite::EcdheRsaAes128GcmSha256,
                        Suite::EcdheEcdsaAes128GcmSha256,
                    ])
                },
                suites(&[0x1302, 0xc02f, 0xc02b]),
            ),
            (
                |p| {
                    p.cipher_suites(&[
                        Suite::EcdheRsaAes128GcmSha256,
                        Suite::Aes128GcmSha256,
                        Suite::Aes256GcmSha384,
                        Suite::Aes128GcmSha256,
                    ])
                },
                suites(&[0xc02f, 0x1301, 0x1302]),
            ),
            (
                |p| p.cipher_suites(&[Suite::Aes128GcmSha256]),
                suites(&[0x1301]),
            ),
            (
                |p| p.min_rsa_bits(3072),
                Leaves {
                    rsa_bits: 3072,
                    ..none
                },
            ),
            (
                |p| p.min_rsa_bits(8193),
                Leaves {
                    rsa_bits: 8193,
                    ..none
                },
            ),
            // Membership is judged immediately, eligibility to share at the end.
            (
                |p| p.first_shares(&[X25519MlKem768]),
                Leaves {
                    shares: Some(&[0x11ec]),
                    ..none
                },
            ),
            (
                |p| p.first_shares(&[Secp384r1MlKem1024]),
                Leaves {
                    shares: Some(&[0x11ed]),
                    ..none
                },
            ),
            (
                |p| p.first_shares(&[]),
                Leaves {
                    shares: Some(&[]),
                    ..none
                },
            ),
        ]
    }

    /// Every sequence of up to three calls, with repetitions: enough to exchange any two
    /// calls after any other. What is permitted is what no call takes away, and neither that
    /// nor the offer depends on the order, but for the order of the suites.
    #[test]
    fn narrowings_intersect_in_any_order() {
        const ALL: [u16; 9] = [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9,
        ];
        let calls = calls();
        let mut usable = 0;
        for (start, versions, groups, suites) in [
            (
                ClientPolicy::public(),
                &[0x0304, 0x0303][..],
                &[0x11ec, 0x18, 0x1d, 0x17][..],
                &ALL[..],
            ),
            (ClientPolicy::private(), &[0x0304], &[0x11ec], &ALL[..3]),
            (
                ClientPolicy::private_with(
                    PrivateExchange::Secp384r1MlKem1024,
                    PrivateAuthentication::P384,
                ),
                &[0x0304],
                &[0x11ed],
                &ALL[..3],
            ),
        ] {
            let public = groups.len() > 1;
            let mut seen: BTreeMap<Vec<usize>, Result<Numbers, ()>> = BTreeMap::new();
            let mut next = vec![(Vec::new(), start.clone())];
            while let Some((path, policy)) = next.pop() {
                let made: Vec<Leaves> = path.iter().map(|&i: &usize| calls[i].1).collect();
                let left = |profile: &[u16], of: fn(&Leaves) -> Option<&'static [u16]>| {
                    let stays = |n: &&u16| made.iter().filter_map(of).all(|l| l.contains(n));
                    profile.iter().filter(stays).copied().collect::<Vec<_>>()
                };
                let outside = |profile: &[u16], list: Option<&[u16]>| {
                    list.is_some_and(|l| l.iter().any(|n| !profile.contains(n)))
                };
                let foreign = made.iter().any(|call| {
                    outside(versions, call.versions)
                        || !call.rule && outside(groups, call.groups)
                        || outside(groups, call.shares)
                        || outside(suites, call.suites)
                });
                let permitted = [
                    left(versions, |l| l.versions),
                    left(groups, |l| l.groups),
                    left(suites, |l| l.suites),
                ];
                let requested = &policy.0;
                let hopeless = foreign || permitted.iter().any(Vec::is_empty);
                assert_eq!(requested.fault.is_some(), hopeless, "{path:?}");
                let mut offer = policy.offer().map(|offer| in_numbers(&offer));
                if hopeless {
                    offer.clone().unwrap_err();
                } else {
                    let own = requested.suites.as_ref().map_or_else(
                        || suites.to_vec(),
                        |list| sorted(numbers(list, Suite::codepoint)),
                    );
                    let holds = [
                        numbers(requested.versions.each(), ProtocolVersion::as_u16),
                        numbers(&requested.groups, NamedGroup::codepoint),
                        own,
                    ];
                    assert_eq!(holds, permitted, "{path:?}");
                    let banned = made.iter().any(|call| call.no_p256);
                    let bits = made.iter().map(|call| call.rsa_bits).max();
                    let bits = if public {
                        bits.unwrap_or(0).max(2048)
                    } else {
                        2048
                    };
                    assert_eq!(requested.signatures.min_rsa_bits, bits, "{path:?}");
                    for id in AlgorithmId::ALL {
                        // ECDSA with any curve can be left with some of them.
                        let Some(operation) = id.kind().one() else {
                            continue;
                        };
                        let name = id.as_str();
                        for usage in [Use::Handshake, Use::Chain] {
                            let expected = start.0.signatures.has(usage, operation)
                                && !(banned && name.contains("secp256r1"))
                                && !(bits > 8192 && name.starts_with("rsa"));
                            assert_eq!(
                                requested.signatures.has(usage, operation),
                                expected,
                                "{path:?}"
                            );
                        }
                    }
                }
                if let Ok(offer) = &mut offer {
                    usable += 1;
                    let within =
                        |part: &[u16], whole: &[u16]| part.iter().all(|n| whole.contains(n));
                    assert!(within(&offer.0, &permitted[0]), "{path:?}");
                    assert!(within(&offer.1, &permitted[1]), "{path:?}");
                    assert!(within(&offer.2, &offer.1), "{path:?}");
                    if offer.0.contains(&0x0304) && made.iter().any(|call| call.shares.is_some()) {
                        assert_eq!(offer.2, left(groups, |l| l.shares), "{path:?}");
                    }
                    assert!(within(&offer.3, &permitted[2]), "{path:?}");
                    offer.3 = sorted(core::mem::take(&mut offer.3));
                }
                let offer = offer.map_err(|_| ());
                let mut any_order = path.clone();
                any_order.sort_unstable();
                let before = seen.entry(any_order).or_insert_with(|| offer.clone());
                assert_eq!(*before, offer, "{path:?}");
                if path.len() < 3 {
                    for (i, (call, _)) in calls.iter().enumerate() {
                        let mut longer = path.clone();
                        longer.push(i);
                        next.push((longer, call(policy.clone())));
                    }
                }
            }
        }
        assert!(usable > 1000, "{usable}");
    }

    /// A policy that offers nothing can offer something once more is taken away, so
    /// that is no fault to keep.
    #[test]
    fn a_failed_plan_is_not_the_end_of_a_policy() {
        let stuck = ClientPolicy::public()
            .versions(&[TLSv1_2])
            .no_256_bit_authentication()
            .min_rsa_bits(SignaturePolicy::MAX_RSA_BITS + 1);
        assert_eq!(stuck.offer(), Err(ConfigError::NoUsableSignatureSchemes));
        let offer = stuck.key_exchange_groups(&[Secp384r1]).offer().unwrap();
        assert_eq!(numbers(&offer.signature_schemes, |s| s.0), [0x0403, 0x0503]);
    }

    /// 0x0403 on a certificate can be P-384 in TLS 1.2 and not in TLS 1.3. So it is
    /// advice for the versions that are offered in the end, whatever turned the other off.
    #[test]
    fn advice_on_certificates_is_for_the_versions_that_are_left() {
        let advised = |policy: ClientPolicy| {
            let offer = policy.no_256_bit_authentication().offer().unwrap();
            let schemes = offer.certificate_schemes.unwrap();
            let p256 = schemes.contains(&SignatureScheme::ECDSA_SECP256R1_SHA256);
            (offer.versions.len(), p256)
        };
        let public = ClientPolicy::public;
        assert_eq!(advised(public()), (2, true));
        assert_eq!(advised(public().tls13_only()), (1, false));
        assert_eq!(advised(public().hybrid_only()), (1, false));
        let suites = public().cipher_suites(&[Suite::Aes256GcmSha384]);
        assert_eq!(advised(suites), (1, false));
        assert_eq!(advised(public().min_rsa_bits(u32::MAX)), (1, false));
        assert_eq!(advised(public().versions(&[TLSv1_2])), (1, true));
    }

    #[test]
    fn the_first_fault_is_told() {
        use PolicySetting::{CipherSuites, FirstShares, KeyExchangeGroups, Versions};
        let (public, private) = (ClientPolicy::public, ClientPolicy::private);
        let old = &[Suite::EcdheRsaAes128GcmSha256];
        for (policy, expected) in [
            (public().versions(&[]), ConfigError::NoUsableVersions),
            (
                public().versions(&[TLSv1_2]).tls13_only(),
                ConfigError::NoUsableVersions,
            ),
            // Not by its number: that is not a version this crate has.
            (
                public().versions(&[TLSv1_3, ProtocolVersion::Unknown(0x0304)]),
                beyond(Versions),
            ),
            (
                public().versions(&[ProtocolVersion::TLSv1_1]),
                beyond(Versions),
            ),
            (private().versions(&[TLSv1_3, TLSv1_2]), beyond(Versions)),
            (
                private().key_exchange_groups(&[X25519MlKem768, Secp384r1]),
                beyond(KeyExchangeGroups),
            ),
            (
                public()
                    .hybrid_only()
                    .key_exchange_groups(&[Secp384r1, X25519]),
                ConfigError::NoUsableGroups,
            ),
            (
                public().versions(&[TLSv1_2]).hybrid_only(),
                ConfigError::NoUsableGroups,
            ),
            (private().cipher_suites(old), beyond(CipherSuites)),
            (
                public().tls13_only().cipher_suites(old),
                ConfigError::NoUsableCipherSuites,
            ),
            (
                public().cipher_suites(&[]),
                ConfigError::NoUsableCipherSuites,
            ),
            // The profile never shares it, whatever is taken away after.
            (
                private().first_shares(&[Secp384r1]).first_shares(&[]),
                beyond(FirstShares),
            ),
            (
                private().cipher_suites(old).versions(&[]),
                beyond(CipherSuites),
            ),
            (
                private().versions(&[]).cipher_suites(old),
                ConfigError::NoUsableVersions,
            ),
        ] {
            assert_eq!(policy.offer(), Err(expected), "{policy:?}");
        }
    }

    /// The shares are judged once, by the groups that are left in the end.
    #[test]
    fn first_shares_are_some_of_those_by_default() {
        let refused = || Err(beyond(PolicySetting::FirstShares));
        let public = || ClientPolicy::public().tls13_only();
        for (policy, expected) in [
            (
                public().first_shares(&[Secp384r1, X25519MlKem768]),
                Ok(vec![X25519MlKem768, Secp384r1]),
            ),
            (public().first_shares(&[Secp384r1]), Ok(vec![Secp384r1])),
            (public().first_shares(&[]), Ok(vec![])),
            (public().first_shares(&[X25519]), refused()),
            (
                public()
                    .first_shares(&[X25519])
                    .key_exchange_groups(&[X25519]),
                Ok(vec![X25519]),
            ),
            // The profile gives the order, so X25519 is the first of the two.
            (
                public()
                    .first_shares(&[X25519])
                    .key_exchange_groups(&[Secp256r1, X25519]),
                Ok(vec![X25519]),
            ),
            (
                public()
                    .key_exchange_groups(&[X25519, Secp384r1])
                    .first_shares(&[X25519]),
                refused(),
            ),
            (public().first_shares(&[Secp384r1]).hybrid_only(), refused()),
            (
                public()
                    .first_shares(&[Secp384r1])
                    .hybrid_only()
                    .first_shares(&[]),
                Ok(vec![]),
            ),
            (
                public().first_shares(&[X25519]).first_shares(&[Secp384r1]),
                Ok(vec![]),
            ),
        ] {
            let shares = policy.offer().map(|offer| offer.first_shares);
            assert_eq!(shares, expected, "{policy:?}");
        }
        // The same if TLS 1.2 is offered besides, and one good share excuses no other.
        let shares = |only: &[NamedGroup]| {
            let policy = ClientPolicy::public().first_shares(only);
            policy.offer().map(|offer| offer.first_shares)
        };
        assert_eq!(shares(&[]), Ok(vec![]));
        assert_eq!(shares(&[Secp384r1]), Ok(vec![Secp384r1]));
        assert_eq!(shares(&[Secp384r1, X25519]), refused());
        // Whether TLS 1.3 is on makes no difference to that.
        let old = ClientPolicy::public().versions(&[TLSv1_2]);
        assert_eq!(
            old.clone().first_shares(&[X25519]).offer().err(),
            refused().err()
        );
        assert_eq!(
            old.first_shares(&[Secp384r1]).offer().unwrap().first_shares,
            []
        );
        // The order and repetitions are no part of a request.
        assert_eq!(
            public().first_shares(&[Secp384r1, X25519MlKem768, Secp384r1]),
            public().first_shares(&[X25519MlKem768, Secp384r1])
        );
    }

    /// The last rule counts, and is judged by what the policy permits on certificates in
    /// the end.
    #[test]
    fn a_rule_for_issuers_replaces_another_and_never_widens() {
        let (accept, refuse) = (IssuerPolicy::accept_p256, IssuerPolicy::refuse_p256);
        let named = || IssuerPolicy::only_private_p256([crate::CertSha256([7; 32])]);
        let public = ClientPolicy::public;
        let rule = |policy: &ClientPolicy| policy.0.resolved_issuers();
        let refused = || Err(beyond(PolicySetting::Issuers));
        assert_eq!(rule(&public()), Ok(IssuerPolicy::default()));
        for issuers in [accept(), refuse(), named()] {
            assert_eq!(rule(&public().issuers(issuers.clone())), Ok(issuers));
        }
        assert_eq!(
            rule(&public().issuers(refuse()).issuers(accept())),
            Ok(accept())
        );

        for strict in [
            public().no_256_bit_authentication(),
            ClientPolicy::private(),
        ] {
            assert_eq!(rule(&strict), Ok(refuse()));
            for issuers in [accept(), named()] {
                assert_eq!(rule(&strict.clone().issuers(issuers.clone())), refused());
                let again = strict.clone().issuers(issuers).issuers(refuse());
                assert_eq!(rule(&again), Ok(refuse()));
                again.offer().unwrap();
            }
            // Nobody is named, so nobody is exempt.
            let nobody = strict.issuers(IssuerPolicy::only_private_p256([]));
            assert!(rule(&nobody).unwrap().refuses_p256_always());
        }
        let late = public().issuers(accept()).no_256_bit_authentication();
        assert_eq!(late.offer(), Err(beyond(PolicySetting::Issuers)));
        // The advice to a server of TLS 1.3 follows the rule.
        let advice = |issuers| {
            let policy = public().tls13_only().issuers(issuers);
            policy.offer().unwrap().certificate_schemes.unwrap()
        };
        let p256 = SignatureScheme::ECDSA_SECP256R1_SHA256;
        assert!(advice(accept()).contains(&p256) && advice(named()).contains(&p256));
        assert!(!advice(refuse()).contains(&p256));
    }

    #[test]
    fn the_highest_floor_for_rsa_counts() {
        let bits = |policy: ClientPolicy| policy.0.signatures.min_rsa_bits;
        let of = |calls: &[u32]| {
            let start = ClientPolicy::public();
            bits(calls.iter().fold(start, |p, &n| p.min_rsa_bits(n)))
        };
        for (calls, expected) in [
            (&[][..], 2048),
            (&[0], 2048),
            (&[2049], 2049),
            (&[8192, 4096, 0], 8192),
            (&[3072, u32::MAX, 2048], u32::MAX),
        ] {
            assert_eq!(of(calls), expected);
        }
        let private = ClientPolicy::private();
        assert_eq!(private.clone().min_rsa_bits(9000), private);
    }

    #[test]
    fn the_last_call_orders_the_suites() {
        let (small, large) = (Suite::Aes128GcmSha256, Suite::Aes256GcmSha384);
        let suites = |policy: ClientPolicy| policy.offer().unwrap().cipher_suites;
        let old = Suite::EcdheRsaAes128GcmSha256;
        let first = ClientPolicy::public().cipher_suites(&[old, small, large, small]);
        assert_eq!(suites(first.clone()), [old, small, large]);
        let again = first.cipher_suites(&[large, Suite::ChaCha20Poly1305Sha256, old]);
        assert_eq!(suites(again.clone()), [large, old]);
        assert_eq!(suites(again.tls13_only()), [large]);
    }
}
