//! Shared TLS client and server configuration. Select a role at connection construction.

use crate::signature_registry::SignatureScheme;
use crate::tls::SupportedCipherSuite;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::ec::BoxedEcdsaPrivateKey;
use crate::rsa::BoxedRsaPrivateKey;
use crate::signature_registry::SignaturePolicy;

use super::groups::NamedGroup;
use super::keylog::KeyLog;
use super::pki::{CrlStore, IssuerPolicy, RootCertStore};
use super::plan::{ClientPlan, ServerPlan, Wanted};
use super::version::ProtocolVersion;
use crate::x509::Time;

/// A signing key for the local endpoint (server certificate signing, or
/// client mTLS signing).
///
/// This enum is held once per [`Config`] (effectively per endpoint), so any
/// variant-size disparity `clippy::large_enum_variant` flags is a non-issue.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
#[non_exhaustive]
pub enum SigningKey {
    /// RSA key; signs RSASSA-PSS under the scheme family the leaf
    /// certificate's SPKI calls for (RFC 8446 §4.2.3): `rsa_pss_rsae_*`
    /// when the leaf carries the key as `rsaEncryption`, `rsa_pss_pss_*`
    /// when as `id-RSASSA-PSS` (RFC 4055) - over the digest the SPKI's
    /// restriction names, preferring SHA-256 when unrestricted. TLS 1.2
    /// also supports PKCS#1 v1.5 for rsaEncryption.
    Rsa(BoxedRsaPrivateKey),
    /// ECDSA key; the scheme is chosen from the curve at sign time.
    Ecdsa(BoxedEcdsaPrivateKey),
    /// An **external** signing key: no key material is held in-process. When the
    /// handshake needs the `CertificateVerify` signature it suspends; the caller fetches the bytes via
    /// [`Connection::signature_request`](crate::tls::Connection::signature_request),
    /// signs them out-of-band (e.g. on a TPM/HSM, synchronously or `.await`ed),
    /// and resumes with
    /// [`Connection::provide_signature`](crate::tls::Connection::provide_signature).
    ///
    /// This is the low-level seam. For a transparent, key-agnostic experience -
    /// where the caller installs a [`HandshakeSigner`](crate::tls::HandshakeSigner) and
    /// drives the handshake with [`Connection::drive`](crate::tls::Connection::drive),
    /// never hand-managing the signature - use
    /// [`ConfigBuilder::private_key`](crate::tls::ConfigBuilder::private_key)
    /// instead (`std` only).
    ///
    /// `schemes` lists the IANA `SignatureScheme` code points the external key
    /// can produce (RFC 8446 §4.2.3 - e.g. `0x0804` rsa_pss_rsae_sha256,
    /// `0x0809` rsa_pss_pss_sha256, `0x0403` ecdsa_secp256r1_sha256), most-preferred
    /// first. A code point no engine verifies is dropped. The endpoint signs with the first one
    /// the peer also offered; the handshake fails if none overlap. The RSA-PSS
    /// entries are narrowed to the family the leaf's SPKI form permits
    /// (`rsa_pss_rsae_*` for `rsaEncryption`, `rsa_pss_pss_*` of the
    /// restricted digest for `id-RSASSA-PSS`), so an RSA signer may list
    /// both. Set the minimum version to TLS 1.3. A configuration admitting
    /// TLS 1.2 fails with [`ConfigError::ExternalSigningRequiresTls13`].
    External {
        /// IANA `SignatureScheme` code points the key can produce, preferred
        /// first.
        schemes: Vec<SignatureScheme>,
    },
}

/// A certificate chain (leaf first) paired with its signing key.
#[derive(Clone)]
#[non_exhaustive]
pub struct Identity {
    /// DER-encoded certificate chain, leaf first.
    pub cert_chain: Option<super::CertChain>,
    /// Signing key matching the leaf certificate.
    pub key: SigningKey,
}

impl SigningKey {
    /// The public half of this key as an algorithm-agnostic
    /// [`AnyPublicKey`](crate::x509::AnyPublicKey), or `None` for
    /// [`SigningKey::External`], which holds no key material in-process.
    pub fn public_key(&self) -> Option<crate::x509::AnyPublicKey> {
        use crate::x509::AnyPublicKey;
        Some(match self {
            SigningKey::Rsa(k) => AnyPublicKey::Rsa(k.public_key()),
            SigningKey::Ecdsa(k) => AnyPublicKey::Ecdsa(k.public_key()),
            SigningKey::External { .. } => return None,
        })
    }
}

impl Identity {
    /// Construct an [`Identity`] from a cert chain (leaf first) and its
    /// signing key. Cross-crate-friendly alternative to literal construction,
    /// which is forbidden by `#[non_exhaustive]`.
    ///
    /// Performs no consistency check; call
    /// [`check_key_matches_leaf`](Self::check_key_matches_leaf) (or build via
    /// [`ConfigBuilder::try_identity`]) to verify the key belongs to the leaf.
    pub fn new(cert_chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        Self {
            cert_chain: super::CertChain::new(cert_chain),
            key,
        }
    }

    /// Verify that the signing key is the key the leaf certificate certifies.
    ///
    /// Compares the key's public half with the leaf's `SubjectPublicKeyInfo`
    /// as canonical SPKI re-encodings (see
    /// [`Certificate::subject_public_key_matches`](crate::x509::Certificate::subject_public_key_matches)),
    /// so encoding differences such as `id-RSASSA-PSS` vs `rsaEncryption`
    /// do not matter. Errors:
    ///
    /// * [`ConfigError::IdentityKeyMismatch`] - the key does not belong to the
    ///   leaf;
    /// * [`ConfigError::IdentityChainEmpty`] - there is no leaf;
    /// * [`ConfigError::IdentityLeaf`] - the leaf (or its SPKI) does not parse.
    ///
    /// A [`SigningKey::External`] carries no key material and passes
    /// unconditionally - the [`HandshakeSigner`](super::HandshakeSigner) path
    /// checks the signer's declared public key instead (see
    /// [`ConfigBuilder::try_private_key`]).
    pub fn check_key_matches_leaf(&self) -> Result<(), ConfigError> {
        match self.key.public_key() {
            Some(pk) => leaf_certifies(
                self.cert_chain
                    .as_ref()
                    .ok_or(ConfigError::IdentityChainEmpty)?
                    .leaf(),
                &pk,
            ),
            None => Ok(()),
        }
    }
}

/// Shared body of [`Identity::check_key_matches_leaf`] and
/// [`ConfigBuilder::try_private_key`]: does `chain[0]` certify `key`?
fn leaf_certifies(leaf_der: &[u8], key: &crate::x509::AnyPublicKey) -> Result<(), ConfigError> {
    let leaf = crate::x509::Certificate::parse_der(leaf_der).map_err(ConfigError::IdentityLeaf)?;
    if leaf
        .subject_public_key_matches(key)
        .map_err(ConfigError::IdentityLeaf)?
    {
        Ok(())
    } else {
        Err(ConfigError::IdentityKeyMismatch)
    }
}

/// Client-authentication policy for a server (mTLS).
#[derive(Clone)]
#[non_exhaustive]
pub struct ClientAuth {
    /// Trust anchors for verifying the peer's chain.
    pub roots: RootCertStore,
    /// When `true`, no-cert clients are rejected with `certificate_required`
    /// (RFC 8446 §4.3.2). When `false`, anonymous clients are allowed.
    pub required: bool,
}

impl ClientAuth {
    /// Construct a [`ClientAuth`] policy from a trust store and a
    /// `required` flag (see the field for semantics). Cross-crate-friendly
    /// alternative to literal construction, which is forbidden by
    /// `#[non_exhaustive]`.
    pub fn new(roots: RootCertStore, required: bool) -> Self {
        Self { roots, required }
    }
}

/// Whether a server certificate must be for the name the client asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameCheck {
    Required,
    /// Set by [`ConfigBuilder::dangerously_accept_invalid_hostnames`] alone.
    Exempt,
}

#[derive(Clone)]
pub(crate) enum ServerAuth {
    Builtin(NameCheck),
    Dangerous,
    Platform(PlatformVerifier, NameCheck),
}

/// Who decides about a server in place of the built-in path check.
#[derive(Clone)]
pub(crate) enum PlatformVerifier {
    /// A verifier of the caller's, which gives its verdict and no more.
    Opaque(Arc<dyn CertificateVerifier>),
    /// The verifier of this machine, which also says what path it chose.
    #[cfg(feature = "system-trust")]
    System(Arc<dyn PathVerifier>),
}

impl PlatformVerifier {
    /// Whether the rules for the issuers of a path can be applied to its verdict.
    fn tells_the_path(&self) -> bool {
        match self {
            Self::Opaque(_) => false,
            #[cfg(feature = "system-trust")]
            Self::System(_) => true,
        }
    }
}

/// A verifier that tells what its acceptance rests on.
#[cfg(feature = "system-trust")]
pub(crate) trait PathVerifier: Send + Sync {
    /// The path of a server that is accepted. It is one chain of certificates from
    /// the server's up to a trust anchor, each followed by its issuer. More chains
    /// follow if the anchor is trusted because of another one, see
    /// `CERT_CHAIN_CONTEXT` of Windows.
    fn accepted_path(
        &self,
        peer: &PeerCertificates<'_>,
    ) -> Result<Vec<Vec<Vec<u8>>>, super::VerifierError>;
}

impl Default for ServerAuth {
    fn default() -> Self {
        Self::Builtin(NameCheck::Required)
    }
}

impl ServerAuth {
    /// The same trust without the name. From `Dangerous` this is the
    /// built-in check: the later, narrower choice replaces the earlier one.
    pub(crate) fn exempt_name(self) -> Self {
        match self {
            Self::Builtin(_) | Self::Dangerous => Self::Builtin(NameCheck::Exempt),
            Self::Platform(verifier, _) => Self::Platform(verifier, NameCheck::Exempt),
        }
    }
    pub(crate) fn name_check(&self) -> NameCheck {
        match self {
            Self::Builtin(name) | Self::Platform(_, name) => *name,
            // Nothing is checked, but nobody asked for the exemption either.
            Self::Dangerous => NameCheck::Required,
        }
    }
    pub(crate) fn requires_name(&self) -> bool {
        !matches!(self, Self::Dangerous)
    }
    pub(crate) fn runs_own_verifier(&self) -> bool {
        matches!(self, Self::Platform(..))
    }
    pub(crate) fn chain_status(&self) -> ChainStatus {
        match self {
            Self::Builtin(_) => ChainStatus::Verified,
            Self::Dangerous | Self::Platform(..) => ChainStatus::Unchecked,
        }
    }
}

/// Whether the built-in path check applies. Platform verification runs
/// separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainStatus {
    Verified,
    Unchecked,
}

/// Supplies the time certificates are checked at.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch, or `None` if wall time is unavailable.
    fn unix_seconds(&self) -> Option<u64>;
}

/// The operating system's wall clock.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_seconds(&self) -> Option<u64> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs())
    }
}

/// Configuration for TLS 1.2 and TLS 1.3. Use [Config::builder] to configure a peer.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// Clock for built-in certificate verification.
    /// Platform verifiers may apply the platform's own time policy.
    pub(crate) clock: Arc<dyn Clock>,
    // ---- Protocol versions ----
    /// Lowest version this endpoint is willing to negotiate.
    pub(crate) min_version: ProtocolVersion,
    /// Highest supported version.
    pub(crate) max_version: ProtocolVersion,

    // ---- Identity ----
    /// Cert chain + signing key. Required for server role; optional for
    /// client (mTLS).
    pub(crate) identity: Option<Identity>,

    // ---- Trust ----
    /// Trust anchors for verifying the peer's chain.
    pub(crate) roots: RootCertStore,
    /// CRLs consulted during chain validation. Empty by default.
    pub(crate) crls: CrlStore,
    /// Signature-algorithm policy (chain + CertificateVerify / SKE sig),
    /// applied to the peer's certificates and handshake signature. The
    /// default ([`SignaturePolicy::modern`]) refuses RSA keys under 2048 bits;
    /// [`ConfigBuilder::min_rsa_key_bits`] lowers that floor for legacy
    /// peers on this `Config` only. It governs keys that *sign*.
    pub(crate) signature_policy: SignaturePolicy,
    /// Which keys the issuers of the peer's certificates may have.
    pub(crate) issuer_policy: IssuerPolicy,

    // ---- Client-side ----
    /// The client's reference identity. Only DNS names are sent in SNI.
    pub(crate) server_name: Option<super::ReferenceName>,
    pub(crate) server_auth: ServerAuth,
    /// Optional fixed time for built-in certificate validity checks
    /// (`notBefore`/`notAfter`), including mTLS. Otherwise use [`Self::clock`].
    pub(crate) verification_time: Option<Time>,

    /// Ask a TLS 1.3 server to staple a CRL.
    pub(crate) request_stapled_crl: bool,

    // ---- Server-side ----
    /// Client-authentication policy. `None` = no client auth.
    pub(crate) client_auth: Option<ClientAuth>,
    /// DER bytes of a CRL to staple in the TLS 1.3 `Certificate` message
    /// (TLS 1.2 has no per-cert extension slot), for a client that asks.
    pub(crate) stapled_crl: Option<Vec<u8>>,
    /// DER bytes of an OCSP `OCSPResponse` to staple (RFC 6066 §8 + RFC
    /// 6960). On TLS 1.2 the server emits it as the body of a
    /// `CertificateStatus` handshake message; on TLS 1.3 it is carried in
    /// the leaf `CertificateEntry`'s per-cert `status_request` extension.
    /// Honoured only when the client advertised `status_request` in its
    /// `ClientHello`.
    pub(crate) stapled_ocsp_response: Option<Vec<u8>>,
    /// What a TLS 1.3 server staples on each certificate of its chain besides
    /// that, for tests of clients: this server staples on the leaf alone.
    #[cfg(test)]
    pub(crate) chain_ocsp_responses: Vec<Option<Vec<u8>>>,

    // ---- Both ----
    /// ALPN protocols. Client: preferences offered. Server: accepted set in
    /// preference order.
    pub(crate) alpn_protocols: Vec<Vec<u8>>,
    /// Cipher-suite restriction in preference order.
    /// `None` (the default) offers the library's full curated set, TLS 1.3
    /// suites first and each version ranked for this CPU: AES-GCM before
    /// ChaCha20-Poly1305 where AES-GCM runs on hardware instructions,
    /// ChaCha20-Poly1305 first where it does not. An observer can tell the
    /// two orders apart; set a list for an offer that is the same everywhere.
    /// When set,
    /// only suites that appear in BOTH this list and the engine's supported set
    /// are offered, ordered by this list - the seam for curl-style `--ciphers`
    /// / `--tls13-ciphers`. Fail-closed: a list that excludes every suite the
    /// configured protocol version(s) support makes
    /// [`ConfigBuilder::build`] fail with
    /// [`ConfigError::NoUsableCipherSuites`]
    /// instead of silently falling back to the full set (which would let a
    /// typo'd suite ID re-enable everything). A list matching only some of
    /// the enabled versions is fine - versions with no matching suite are
    /// neither offered nor served. TLS 1.3 and 1.2 are both covered (mix 0x13xx
    /// and classic codepoints in one list).
    ///
    /// On a server it is the accept-set, in *server* preference
    /// order: the first listed suite the client offered wins (or the
    /// client's first that is listed, under
    /// [`prefer_server_cipher_order`](Self::prefer_server_cipher_order)
    /// `= false`), and a client offering none of them is refused
    /// (`handshake_failure`). The default is the engine's full set in the
    /// CPU-ranked order above. The server fails closed like the client: a list
    /// naming no suite of any configured version is refused the same way.
    /// An endpoint whose list names suites of only one of
    /// TLS 1.2 / TLS 1.3 negotiates that version only - like OpenSSL, which
    /// disables TLS 1.3 when no 1.3 cipher suite is configured - rather than
    /// failing every handshake of the other.
    pub(crate) cipher_suites: Option<Vec<SupportedCipherSuite>>,
    /// Server: `true` (the default) picks the negotiated cipher suite in the
    /// server's preference order - the order of
    /// [`cipher_suites`](Self::cipher_suites), or the engine's default
    /// order - from those the client offered. `false` follows the client's
    /// order instead: the first suite of the ClientHello the server accepts
    /// wins.
    ///
    /// Applies to servers only. OpenSSL follows the client unless
    /// `SSL_OP_CIPHER_SERVER_PREFERENCE` is set, so PHP's
    /// `honor_cipher_order` stream option (default `false`) maps directly to
    /// this field. Either way only suites both sides accept can be chosen.
    pub(crate) prefer_server_cipher_order: bool,
    /// See [`ConfigBuilder::key_shares`]. `None` leaves it to
    /// `super::groups::first_shares`.
    pub(crate) key_shares: Option<Vec<NamedGroup>>,
    /// See [`ConfigBuilder::key_exchange_groups`]. `None` is the default of the
    /// role, which only a connection has.
    pub(crate) key_exchange_groups: Option<Vec<NamedGroup>>,
    /// `record_size_limit` extension (RFC 8449). `None` = library default.
    pub(crate) record_size_limit: Option<RecordSizeLimit>,
    /// Require Extended Master Secret in TLS 1.2 (default). Setting this
    /// to false permits handshakes with legacy peers. Connections
    /// without EMS cannot export keying material.
    pub(crate) require_extended_master_secret: bool,

    // ---- Observability ----
    /// Optional sink receiving every traffic / master secret as it is
    /// derived (NSS `SSLKEYLOGFILE` format). When `None`, secrets stay
    /// internal to the engine. Used to feed Wireshark / NSS-format key
    /// logs.
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,

    /// Optional entropy source for all randomness this endpoint draws (server
    /// random, ephemeral ECDHE / ML-KEM key shares, RSA-PSS salts).
    /// Shared (`Arc`) across every
    /// connection built from this `Config`.
    ///
    /// Defaults to the platform entropy source where available. Install a
    /// caller-owned source with [`ConfigBuilder::rng`]. A missing source
    /// makes [`ConfigBuilder::build`] fail with
    /// [`ConfigError::MissingEntropySource`].
    pub(crate) rng: Option<Arc<dyn EntropySource>>,

    /// Transparent pluggable private key (TPM/HSM or in-process), installed via
    /// [`ConfigBuilder::private_key`]. When set, the identity signature is
    /// brokered through this key during [`super::Connection::drive`] and the
    /// caller never hand-manages the signature. See [`super::HandshakeSigner`].
    pub(crate) signer: Option<Arc<dyn super::signer::HandshakeSigner>>,

    /// A caller-supplied check of the peer's X.509 certificate chain, run
    /// during the handshake after the built-in checks, which can reject the
    /// peer with a fatal alert of its choosing (`unknown_ca`,
    /// `access_denied`, ...). See [`CertificateVerifier`]. `None` (the
    /// default) runs only the built-in verification.
    ///
    /// Client role: called with the server's chain on every handshake,
    /// even when built-in verification is disabled. For delegated trust
    /// use [`ConfigBuilder::platform_verifier`]. Server role: called with a client's chain under
    /// [`client_auth`](Self::client_auth) once it validated against the
    /// client-auth roots. Not called when the peer sent no certificate.
    ///
    /// Applies to both versions.
    pub(crate) certificate_verifier: Option<Arc<dyn CertificateVerifier>>,
    /// What every connection built from this configuration shares, worked
    /// out on first use: the validation verdict and the engine
    /// configurations. Clones share it; [`Config::edit`] drops it.
    pub(crate) engines: Arc<Engines>,
}

/// The per-configuration work a connection constructor would otherwise
/// repeat: validation, and translation into each engine's configuration.
/// The fields of a [`Config`] cannot change after [`ConfigBuilder::build`]
/// (outside the crate's own tests, through [`Config::edit`]), so each is
/// computed once and shared behind an `Arc`.
#[derive(Default)]
pub(crate) struct Engines {
    pub(crate) common: std::sync::OnceLock<Arc<super::opts::EngineCommon>>,
    pub(crate) versions: std::sync::OnceLock<Result<Versions, ConfigError>>,
    pub(crate) server13: std::sync::OnceLock<Result<Arc<super::conn::ServerConfig>, super::Error>>,
    pub(crate) server12:
        std::sync::OnceLock<Result<Arc<super::conn::ServerConfig12>, super::Error>>,
    pub(crate) client13: std::sync::OnceLock<Result<super::conn::ClientConfig, super::Error>>,
    pub(crate) client12: std::sync::OnceLock<Result<super::conn::ClientConfig12, super::Error>>,
}

/// A caller-supplied peer-certificate check, installed via
/// [`ConfigBuilder::certificate_verifier`] (see
/// [`Config::certificate_verifier`] for when it runs).
///
/// Either answer but `Ok` ends the handshake, and the peer receives a fatal
/// alert once the caller flushes the output. [`VerifierError::Refused`] becomes
/// [`Error::Certificate`](super::Error::Certificate) with the reason and the
/// alert the verifier gave. [`VerifierError::Unavailable`] becomes
/// [`Error::VerifierUnavailable`](super::Error::VerifierUnavailable) and
/// `internal_error`, and so does a refusal that chose `internal_error` itself.
/// A closure code (0 or 90) cannot signal a refusal, and is sent as
/// `internal_error` too, but it stays a refusal.
///
/// The verifier can only reject: a chain the built-in verification refused
/// fails before it is called (with that failure's own alert), so it cannot
/// override a rejection. Use [`ConfigBuilder::platform_verifier`] to delegate server trust.
///
/// [`VerifierError::Refused`]: super::VerifierError::Refused
/// [`VerifierError::Unavailable`]: super::VerifierError::Unavailable
pub trait CertificateVerifier: Send + Sync {
    /// Checks `peer`. An [`AlertDescription`](super::AlertDescription) or a
    /// [`CertificateReason`](super::CertificateReason) converts into a refusal,
    /// and `?` passes on what
    /// [`verify_server_with`](PeerCertificates::verify_server_with) found.
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), super::VerifierError>;

    /// Whether `verify` can wait on disk or network. A connection using such
    /// a verifier reports it through
    /// [`Connection::verifier_blocks`](super::Connection::verifier_blocks),
    /// and `TlsStream::new_async` then feeds handshake bytes on another
    /// thread. The default is `false`.
    fn blocks(&self) -> bool {
        false
    }
}

/// What TLS itself established about a peer's certificate before it called a
/// [`CertificateVerifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateVerification {
    /// Nothing: verification is off or delegated to a platform verifier.
    Unchecked,
    /// The built-in verification accepted the chain (trust anchor, validity,
    /// revocation), and no name was compared: the chain is a client's, or
    /// the configuration
    /// [accepts any name](ConfigBuilder::dangerously_accept_invalid_hostnames).
    Chain,
    /// The built-in verification accepted the chain, and the certificate is
    /// for the server name.
    ChainAndName,
}

/// What a [`CertificateVerifier`] is shown: what the peer presented, and the
/// moment the handshake judges it at.
///
/// Read-only, and made by a handshake alone. To check the peer against roots,
/// CRLs or signature rules of your own, use
/// [`verify_server_with`](Self::verify_server_with) or
/// [`verify_client_with`](Self::verify_client_with): they judge the evidence
/// the built-in verification judges, at the same time, and read no clock.
///
/// ```compile_fail,E0616
/// # use straumr_tls::tls::PeerCertificates;
/// fn unstapled(mut peer: PeerCertificates<'_>) {
///     peer.verification_time = None;
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct PeerCertificates<'a> {
    pub(crate) chain: &'a super::CertChain,
    pub(crate) server_name: Option<&'a super::ReferenceName>,
    pub(crate) verification: CertificateVerification,
    pub(crate) name_exempt: bool,
    pub(crate) peer_is_server: bool,
    pub(crate) stapled: super::conn::peer::Stapled<'a>,
    pub(crate) verification_time: Option<&'a Time>,
}

impl<'a> PeerCertificates<'a> {
    /// The peer's chain as received, DER, leaf first.
    pub fn chain(&self) -> &'a super::CertChain {
        self.chain
    }

    /// The client's normalized reference identity. Absent on the server
    /// and on clients with verification disabled and no name configured.
    pub fn server_name(&self) -> Option<&'a super::ReferenceName> {
        self.server_name
    }

    /// What the built-in verification established before this call.
    pub fn verification(&self) -> CertificateVerification {
        self.verification
    }

    /// The configuration
    /// [accepts a certificate for another name](ConfigBuilder::dangerously_accept_invalid_hostnames).
    /// A verifier that compares the name itself should then not refuse for
    /// that, and only for that. A request, not a finding: it says nothing
    /// about whether the name matches. Always `false` for client
    /// certificates and with verification disabled.
    pub fn name_exempt(&self) -> bool {
        self.name_exempt
    }

    /// `true` when this is a server's chain (we are the client), `false`
    /// for a client certificate a server checks (mTLS).
    pub fn peer_is_server(&self) -> bool {
        self.peer_is_server
    }

    /// The DER `OCSPResponse` the server stapled (RFC 6066 §8) on the
    /// certificate at `index` of [`chain`](Self::chain()). Index 0 is the leaf.
    /// Only a TLS 1.3 server can staple on the others too. `None` when there is
    /// none and on the server role.
    ///
    /// Unchecked when [`verification`](Self::verification()) is `Unchecked`.
    /// The built-in verification accepts a response only if it vouches for its
    /// certificate, but does not judge one on a certificate that the path to a
    /// trust anchor did not need.
    pub fn ocsp_response(&self, index: usize) -> Option<&'a [u8]> {
        self.stapled.ocsp(index)
    }

    /// The DER CRL the server stapled at this client's
    /// [request](ConfigBuilder::request_stapled_crl), as it came. It says
    /// that one was sent and no more: not that it is signed, current or about
    /// any certificate of the chain, whatever
    /// [`verification`](Self::verification()) says. `None` when the server
    /// stapled none and on the server role.
    pub fn stapled_crl(&self) -> Option<&'a [u8]> {
        self.stapled.crl
    }

    /// The time the chain is to be valid at:
    /// [`ConfigBuilder::verification_time`] when pinned, else a reading of
    /// [`ConfigBuilder::clock`]. It is the reading the built-in verification
    /// used, and a verifier checks validity at this time, not at a clock of
    /// its own.
    ///
    /// `None` when neither gives a time, which the built-in verification
    /// refuses with
    /// [`Error::NoVerificationTime`](super::Error::NoVerificationTime), as do
    /// the checks here. A verifier of its own making should refuse too:
    /// another time in its place would be a second judgement.
    pub fn verification_time(&self) -> Option<&'a Time> {
        self.verification_time
    }

    /// Checks a server against `policy` with the built-in checks, as if the
    /// handshake had been configured with it: path, validity and usage, the
    /// service name, and what the server stapled (the OCSP responses on the
    /// certificates of the path and the CRL), all at [`verification_time`](Self::verification_time()).
    ///
    /// A stapled CRL counts beside those of `policy`. One that cannot be read
    /// fails a check that nothing else fails, with
    /// [`CertificateReason::StapledCrl`](super::CertificateReason::StapledCrl). Nothing
    /// here requires the server to staple one: an issuer that neither it nor
    /// `policy` has a CRL of is not checked for revocation.
    ///
    /// The name is left out only where the handshake's own configuration
    /// [exempts it](Self::name_exempt()). Disabling verification does not, so
    /// under [`ConfigBuilder::dangerously_accept_invalid_certificates`] this
    /// compares it.
    ///
    /// Fails with [`Error::InappropriateState`](super::Error::InappropriateState)
    /// for a client's certificates, with
    /// [`Error::NoVerificationTime`](super::Error::NoVerificationTime) without
    /// a time and with
    /// [`Error::MissingServerName`](super::Error::MissingServerName) without a
    /// name, exempt or not.
    ///
    /// A verifier returns the error with `?`: a refused certificate stays
    /// refused, for the same reason, and anything else becomes
    /// [`VerifierError::Unavailable`](super::VerifierError::Unavailable).
    pub fn verify_server_with(
        &self,
        policy: &super::CertificatePolicy,
    ) -> Result<(), super::Error> {
        if !self.peer_is_server {
            return Err(super::Error::InappropriateState);
        }
        let name = self.server_name.ok_or(super::Error::MissingServerName)?;
        let time = self
            .verification_time
            .ok_or(super::Error::NoVerificationTime)?;
        let check = if self.name_exempt {
            NameCheck::Exempt
        } else {
            NameCheck::Required
        };
        super::conn::peer::verify_server(
            &policy.trust(),
            self.chain,
            self.stapled,
            name,
            check,
            time,
        )
        .map(|_| ())
    }

    /// Checks a client's certificates against `policy`, whose roots are then
    /// the ones trusted to certify clients, at
    /// [`verification_time`](Self::verification_time()).
    ///
    /// Fails with [`Error::InappropriateState`](super::Error::InappropriateState)
    /// for a server's certificates. The other errors are those of
    /// [`verify_server_with`](Self::verify_server_with).
    pub fn verify_client_with(
        &self,
        policy: &super::CertificatePolicy,
    ) -> Result<(), super::Error> {
        if self.peer_is_server {
            return Err(super::Error::InappropriateState);
        }
        let time = self
            .verification_time
            .ok_or(super::Error::NoVerificationTime)?;
        policy.verify_client_chain(self.chain.as_slice(), time)
    }
}

/// A caller-supplied entropy source (e.g. a TPM/HSM RNG), installed via
/// [`Config::rng`].
///
/// Implementations MUST be cryptographically secure - the bytes seed keys,
/// nonces, and signature salts. `fill` takes `&self` (not `&mut self`) so one
/// source can be shared across connections behind an `Arc`; the implementation
/// owns any interior synchronization. A successful draw fills the entire buffer.
pub trait EntropySource: Send + Sync {
    /// Fills `dest` entirely with cryptographically secure random bytes.
    fn fill(&self, dest: &mut [u8]);

    /// Fills the whole buffer or reports failure.
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
        self.fill(dest);
        Ok(())
    }
}

/// Adapts the platform RNG for shared use by endpoints.
#[cfg(any(unix, windows, // wasm: matches the targets for which `rng::OsRng` is defined.
        all(target_arch = "wasm32", target_os = "unknown")))]
impl EntropySource for crate::rng::OsRng {
    fn fill(&self, dest: &mut [u8]) {
        use crate::rng::RngCore;
        // `OsRng` is a stateless ZST; a fresh value is equivalent.
        let mut r = crate::rng::OsRng;
        r.fill_bytes(dest);
    }

    fn try_fill(&self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
        use crate::rng::RngCore;
        crate::rng::OsRng.try_fill_bytes(dest)
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            min_version: ProtocolVersion::TLSv1_2,
            max_version: ProtocolVersion::TLSv1_3,
            identity: None,
            roots: RootCertStore::new(),
            crls: CrlStore::new(),
            signature_policy: SignaturePolicy::modern(),
            issuer_policy: IssuerPolicy::default(),
            server_name: None,
            server_auth: ServerAuth::default(),
            clock: Arc::new(SystemClock),
            verification_time: None,
            client_auth: None,
            stapled_crl: None,
            request_stapled_crl: false,
            stapled_ocsp_response: None,
            #[cfg(test)]
            chain_ocsp_responses: Vec::new(),
            alpn_protocols: Vec::new(),
            cipher_suites: None,
            prefer_server_cipher_order: true,
            key_shares: None,
            key_exchange_groups: None,
            record_size_limit: None,
            require_extended_master_secret: true,
            key_log: None,
            #[cfg(any(unix, windows, all(target_arch = "wasm32", target_os = "unknown")))]
            rng: Some(Arc::new(crate::rng::OsRng)),
            #[cfg(not(any(unix, windows, all(target_arch = "wasm32", target_os = "unknown"))))]
            rng: None,
            signer: None,
            certificate_verifier: None,
            engines: Arc::default(),
        }
    }
}

impl Config {
    /// A fresh builder for [`Config`].
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder {
            inner: Config::default(),
            pending_name: None,
        }
    }

    /// A builder starting from this configuration, to change some settings
    /// and [`build`](ConfigBuilder::build) a new one; this one is unchanged.
    pub fn to_builder(&self) -> ConfigBuilder {
        let mut inner = self.clone();
        inner.engines = Arc::default();
        ConfigBuilder {
            inner,
            pending_name: None,
        }
    }

    /// Bind a validated client reference identity while sharing the engine
    /// configurations. Only DNS names are sent as SNI.
    pub fn with_server_name(&self, name: super::ReferenceName) -> Config {
        let mut named = self.clone();
        named.server_name = Some(name);
        named
    }

    /// What the built-in verification checks a server against. `None` where it
    /// does not judge servers: under
    /// [`ConfigBuilder::platform_verifier`] and
    /// [`ConfigBuilder::dangerously_accept_invalid_certificates`].
    ///
    /// The policy holds no time and no name. A pinned
    /// [`ConfigBuilder::verification_time`], a hostname exemption and an
    /// additional [`CertificateVerifier`] stay with the configuration.
    pub fn server_policy(&self) -> Option<super::CertificatePolicy> {
        (self.server_auth.chain_status() == ChainStatus::Verified)
            .then(|| self.policy_over(&self.roots))
    }

    /// What a server checks client certificates against, or `None` without
    /// [`ConfigBuilder::client_auth`]. The roots for servers are never used
    /// in its place. See [`server_policy`](Self::server_policy) for what is
    /// left out.
    pub fn client_policy(&self) -> Option<super::CertificatePolicy> {
        self.client_auth
            .as_ref()
            .map(|auth| self.policy_over(&auth.roots))
    }

    fn policy_over(&self, roots: &RootCertStore) -> super::CertificatePolicy {
        super::CertificatePolicy::new(roots.clone())
            .with_crls(self.crls.clone())
            .with_signature_policy(self.signature_policy.clone())
            .with_issuer_policy(self.issuer_policy.clone())
    }

    /// The ALPN protocols: a client's offer, or a server's accepted set, in
    /// preference order.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.alpn_protocols
    }

    /// The entropy source, if one is installed.
    pub fn entropy_source(&self) -> Option<&Arc<dyn EntropySource>> {
        self.rng.as_ref()
    }

    /// Whether the identity signs through a [`HandshakeSigner`](super::HandshakeSigner)
    /// installed with [`ConfigBuilder::private_key`].
    pub fn has_handshake_signer(&self) -> bool {
        self.signer.is_some()
    }

    /// Whether a TLS 1.2 peer must negotiate Extended Master Secret; see
    /// [`ConfigBuilder::require_extended_master_secret`].
    pub fn requires_extended_master_secret(&self) -> bool {
        self.require_extended_master_secret
    }
    /// Changes fields of a built configuration and drops everything worked
    /// out from the old values, so the next connection validates and
    /// translates afresh. Only the crate's own tests edit a built
    /// configuration; everyone else goes through [`Config::to_builder`].
    #[cfg(test)]
    pub(crate) fn edit(&mut self, change: impl FnOnce(&mut Config)) {
        change(self);
        self.engines = Arc::default();
    }

    /// The verdict of [`validate`](Self::validate), worked out once per
    /// configuration and shared by its clones.
    pub(crate) fn versions(&self) -> Result<Versions, ConfigError> {
        self.engines
            .versions
            .get_or_init(|| self.validate())
            .clone()
    }

    /// What a client with this configuration offers.
    pub(crate) fn client_plan(&self) -> Result<ClientPlan, ConfigError> {
        let versions = self.versions()?;
        let groups = self.client_groups();
        ClientPlan::new(&self.wanted(versions, &groups), self.key_shares.as_deref())
    }

    /// What a server with this configuration serves.
    pub(crate) fn server_plan(&self) -> Result<ServerPlan, ConfigError> {
        let versions = self.versions()?;
        let groups = self.server_groups();
        ServerPlan::new(&self.wanted(versions, &groups), self.client_auth.is_some())
    }

    fn wanted<'a>(&'a self, versions: Versions, groups: &'a [NamedGroup]) -> Wanted<'a> {
        Wanted {
            versions,
            groups,
            suites: self.cipher_suites.as_deref(),
            signatures: &self.signature_policy,
            issuers: &self.issuer_policy,
        }
    }

    /// The groups a client offers.
    pub(crate) fn client_groups(&self) -> Vec<NamedGroup> {
        super::groups::resolve(self.key_exchange_groups.as_deref(), &NamedGroup::CLIENT)
    }

    /// The groups a server accepts.
    pub(crate) fn server_groups(&self) -> Vec<NamedGroup> {
        super::groups::resolve(self.key_exchange_groups.as_deref(), &NamedGroup::SERVER)
    }

    /// The versions that the range, the cipher suites and the groups leave, the
    /// same for both roles. A client that offered another could only fail with it,
    /// and with a server that would have taken a version that works. This is
    /// settled before anything is heard from a peer and never again, so no peer
    /// can lower it.
    fn effective_versions(&self) -> Result<Versions, ConfigError> {
        let supported = |v| matches!(v, ProtocolVersion::TLSv1_2 | ProtocolVersion::TLSv1_3);
        if !supported(self.min_version) || !supported(self.max_version) {
            return Err(ConfigError::UnsupportedVersion);
        }
        if version_rank(self.min_version) > version_rank(self.max_version) {
            return Err(ConfigError::InvertedVersions);
        }
        let range = Versions::from_flags(
            self.min_version == ProtocolVersion::TLSv1_2,
            self.max_version == ProtocolVersion::TLSv1_3,
        )
        .ok_or(ConfigError::UnsupportedVersion)?;
        // The defaults of both roles have some for TLS 1.2.
        self.wanted(range, &self.client_groups()).negotiable()
    }

    /// Checks every rule that holds for this configuration whatever role it
    /// is later used in. [`ConfigBuilder::build`] runs it, and records the
    /// verdict for the connection constructors through
    /// [`versions`](Self::versions).
    pub(crate) fn validate(&self) -> Result<Versions, ConfigError> {
        let versions = self.effective_versions()?;
        // Whatever the versions, so that the answer does not change with them.
        super::groups::first_shares(&self.client_groups(), self.key_shares.as_deref())?;
        if let Some(id) = &self.identity {
            // An entry without bytes is no certificate either. What is in the
            // others, the checked ways to install an identity look at.
            if id
                .cert_chain
                .as_ref()
                .is_none_or(|chain| chain.as_slice().iter().any(Vec::is_empty))
            {
                return Err(ConfigError::IdentityChainEmpty);
            }
            versions.check_signing(id, self.min_version)?;
        }
        if self.rng.is_none() {
            return Err(ConfigError::MissingEntropySource);
        }
        if self.server_auth.runs_own_verifier()
            && (self.certificate_verifier.is_some()
                || !self.roots.is_empty()
                || self.roots.distrusts_any()
                || !self.crls.is_empty()
                || self.verification_time.is_some()
                || !self.signature_policy.is_modern())
        {
            return Err(ConfigError::PlatformVerifierConflict);
        }
        // Where the path is not known, nobody could tell who issued what.
        if let ServerAuth::Platform(verifier, _) = &self.server_auth
            && self.issuer_policy.restricts()
            && !verifier.tells_the_path()
        {
            return Err(ConfigError::PlatformVerifierConflict);
        }
        // Nor does a platform verifier look at a stapled CRL.
        if self.server_auth.runs_own_verifier()
            && self.request_stapled_crl
            && versions != Versions::Tls12
        {
            return Err(ConfigError::PlatformVerifierConflict);
        }
        // The clients that ask would refuse the server over a CRL they cannot
        // read, so it fails here. Size first: it bounds what is parsed.
        if versions != Versions::Tls12 {
            let crl = self.stapled_crl.as_deref();
            if !super::codec::extension::staples_fit(self.stapled_ocsp_response.as_deref(), crl) {
                return Err(ConfigError::StaplesTooLarge);
            }
            if let Some(crl) = crl {
                CrlStore::from_staple(crl).map_err(ConfigError::StapledCrl)?;
            }
        }
        Ok(versions)
    }
}

/// The versions a [`Config`] speaks, from [`Config::versions`]. Never none.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Versions {
    Tls12,
    Tls13,
    Both,
}

impl Versions {
    /// Those that are in `only` too.
    pub(crate) fn intersect(self, only: &[ProtocolVersion]) -> Option<Self> {
        let left = |v| self.each().contains(&v) && only.contains(&v);
        Self::from_flags(
            left(ProtocolVersion::TLSv1_2),
            left(ProtocolVersion::TLSv1_3),
        )
    }

    pub(crate) fn each(self) -> &'static [ProtocolVersion] {
        match self {
            Self::Tls12 => &[ProtocolVersion::TLSv1_2],
            Self::Tls13 => &[ProtocolVersion::TLSv1_3],
            Self::Both => &[ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2],
        }
    }

    pub(crate) fn from_flags(tls12: bool, tls13: bool) -> Option<Self> {
        match (tls12, tls13) {
            (true, true) => Some(Versions::Both),
            (true, false) => Some(Versions::Tls12),
            (false, true) => Some(Versions::Tls13),
            (false, false) => None,
        }
    }

    fn check_signing(self, id: &Identity, minimum: ProtocolVersion) -> Result<(), ConfigError> {
        // No 1.2 engine may be built with a key that requires suspension. Only
        // the range says so, not what the suites happen to leave of it.
        if minimum != ProtocolVersion::TLSv1_3
            && !id.key.supports_signing_version(ProtocolVersion::TLSv1_2)
        {
            return Err(ConfigError::ExternalSigningRequiresTls13);
        }
        let leaf = id.key.leaf_form(
            id.cert_chain
                .as_ref()
                .map_or(&[], super::CertChain::as_slice),
        );
        let supports = |v| !id.key.schemes(v, Some(leaf)).is_empty();
        if (self != Versions::Tls13 && !supports(ProtocolVersion::TLSv1_2))
            || (self != Versions::Tls12 && !supports(ProtocolVersion::TLSv1_3))
        {
            return Err(ConfigError::NoSigningScheme);
        }
        Ok(())
    }
}

/// A [`Config`] that cannot be used, refused by [`ConfigBuilder::build`]
/// and by the connection constructors (as
/// [`Error::Config`](super::Error::Config)), or a
/// [`ClientPolicy`](super::ClientPolicy) that cannot, refused by its
/// [`offer`](super::ClientPolicy::offer).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// The connector has neither bundled nor explicit trust.
    MissingTrust,
    /// The reference identity is neither a DNS name nor an IP address.
    InvalidServerName,
    /// [`Config::min_version`] or [`Config::max_version`] is not TLS 1.2 or
    /// TLS 1.3.
    UnsupportedVersion,
    /// [`Config::min_version`] is above [`Config::max_version`].
    InvertedVersions,
    /// [`ConfigBuilder::key_shares`] names a group that a client with this
    /// configuration does not offer.
    KeyShareNotOffered,
    /// [`Config::key_exchange_groups`] leaves no usable group for the enabled versions.
    NoUsableGroups,
    /// The versions that a policy was narrowed to have none in common.
    NoUsableVersions,
    /// Something asked of a policy goes beyond its profile, and what.
    NotInProfile(super::PolicySetting),
    /// The signature policy permits the peer no handshake signature in any version
    /// that is left. For a [`Config`] this is found when a connection is made, by a
    /// client or by a server that asks for certificates.
    NoUsableSignatureSchemes,
    /// The configured protocol range includes TLS 1.2, which cannot
    /// suspend the handshake for external signing.
    ExternalSigningRequiresTls13,
    /// The identity has no signing scheme for a usable TLS version.
    NoSigningScheme,
    /// The [`Config::cipher_suites`] restriction excludes every cipher suite
    /// the configured protocol versions support.
    NoUsableCipherSuites,
    /// No entropy source: the sans-I/O engine takes randomness as an input
    /// and never falls back to a default, so install one with
    /// [`ConfigBuilder::rng`] (or [`ConfigBuilder::os_rng`]).
    MissingEntropySource,
    /// A record limit outside the RFC 8449 bounds.
    RecordSizeLimit,
    /// [`ConfigBuilder::platform_verifier`] delegates trust to the platform,
    /// and something else that decides trust is also configured: roots,
    /// distrust entries, CRLs, a pinned verification time, a non-default
    /// signature policy, a certificate verifier or, where TLS 1.3 is offered, a
    /// request for a stapled CRL. An [`IssuerPolicy`] that refuses anything is one
    /// too, except beside `SystemTrust`, which applies it.
    PlatformVerifierConflict,
    /// A server role was asked for without an identity.
    MissingIdentity,
    /// [`ConfigBuilder::stapled_crl`] is no CRL a client of this crate would
    /// read, and why not.
    StapledCrl(super::StoreError),
    /// The stapled CRL and OCSP response do not fit into the leaf's extensions
    /// in a TLS 1.3 `Certificate` message: 65535 bytes, with 4 bytes of
    /// framing for the CRL and 8 for the response.
    StaplesTooLarge,
    /// The [`Identity`] has no certificate, or an empty one.
    IdentityChainEmpty,
    /// The leaf certificate of the [`Identity`] cannot be read.
    IdentityLeaf(crate::x509::Error),
    /// The public key that a [`HandshakeSigner`](super::HandshakeSigner)
    /// declares cannot be read.
    SignerKey(crate::x509::Error),
    /// The signing key handed to [`ConfigBuilder::try_identity`], or the one a
    /// [`HandshakeSigner`](super::HandshakeSigner) declares to
    /// [`ConfigBuilder::try_private_key`], is not the key the leaf certificate
    /// certifies. Unchecked, only the *peer* would find out, as a signature
    /// that does not verify.
    IdentityKeyMismatch,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            ConfigError::StapledCrl(_) => "stapled_crl cannot be used",
            ConfigError::IdentityChainEmpty => "the identity has no certificate",
            ConfigError::IdentityLeaf(_) => "the leaf certificate of the identity cannot be read",
            ConfigError::SignerKey(_) => "the public key of the handshake signer cannot be read",
            ConfigError::IdentityKeyMismatch => {
                "the signing key does not match the public key of the leaf certificate"
            }
            ConfigError::StaplesTooLarge => "the stapled CRL and OCSP response are too large",
            ConfigError::InvalidServerName => "invalid TLS server name",
            ConfigError::MissingTrust => "enable webpki-roots or provide explicit trust",
            ConfigError::UnsupportedVersion => {
                "TLS versions other than 1.2 and 1.3 are not supported"
            }
            ConfigError::InvertedVersions => "min_version is above max_version",
            ConfigError::KeyShareNotOffered => "a key share is for a group that is not offered",
            ConfigError::NoUsableGroups => "no usable key-exchange group",
            ConfigError::NoUsableVersions => "no TLS version is left",
            ConfigError::NotInProfile(setting) => setting.why_not(),
            ConfigError::NoUsableSignatureSchemes => {
                "the signature policy permits no handshake signature in a usable TLS version"
            }
            ConfigError::ExternalSigningRequiresTls13 => {
                "external signing requires a minimum version of TLS 1.3"
            }
            ConfigError::NoSigningScheme => {
                "identity has no usable signature scheme for a configured TLS version"
            }
            ConfigError::NoUsableCipherSuites => {
                "cipher_suites restriction matches no supported cipher suite"
            }
            ConfigError::MissingEntropySource => {
                "Config has no entropy source (set ConfigBuilder::rng)"
            }
            ConfigError::RecordSizeLimit => "record_size_limit must be 64 to 16385 bytes",
            ConfigError::PlatformVerifierConflict => {
                "a platform verifier cannot be combined with other trust settings"
            }
            ConfigError::MissingIdentity => "a server needs an identity",
        };
        f.write_str(text)
    }
}

impl core::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::StapledCrl(cause) => Some(cause),
            Self::IdentityLeaf(cause) | Self::SignerKey(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Rank of a [`ProtocolVersion`] for the min/max ordering. Higher is more
/// recent.
fn version_rank(v: ProtocolVersion) -> u8 {
    match v {
        ProtocolVersion::SSLv3 => 1,
        ProtocolVersion::TLSv1_0 => 2,
        ProtocolVersion::TLSv1_1 => 3,
        ProtocolVersion::TLSv1_2 => 4,
        ProtocolVersion::TLSv1_3 => 5,
        ProtocolVersion::Unknown(_) => 0,
    }
}

/// Fluent builder for [`Config`].
/// Choose versions, credentials, trust roots and protocol options before calling [Self::build].
pub struct ConfigBuilder {
    inner: Config,
    // Only a new name needs parsing. A builder from a Config inherits its validated identity.
    pending_name: Option<String>,
}

impl ConfigBuilder {
    /// Supplies the clock certificates are checked by.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.inner.clock = clock;
        self
    }

    /// Lowest version this endpoint will negotiate.
    pub fn min_version(mut self, v: ProtocolVersion) -> Self {
        self.inner.min_version = v;
        self
    }
    /// Highest version this endpoint will negotiate.
    pub fn max_version(mut self, v: ProtocolVersion) -> Self {
        self.inner.max_version = v;
        self
    }
    /// Lowest + highest in one call.
    pub fn versions(mut self, min: ProtocolVersion, max: ProtocolVersion) -> Self {
        self.inner.min_version = min;
        self.inner.max_version = max;
        self
    }
    /// Shorthand: bind both ends to a TLS range (1.2..=1.3).
    pub fn tls_only(mut self) -> Self {
        self.inner.min_version = ProtocolVersion::TLSv1_2;
        self.inner.max_version = ProtocolVersion::TLSv1_3;
        self
    }
    /// Routes all of this endpoint's randomness through `source` (e.g. a
    /// TPM/HSM RNG) instead of the platform [`OsRng`][crate::rng::OsRng]. See
    /// [`Config::rng`] / [`EntropySource`].
    pub fn rng(mut self, source: Arc<dyn EntropySource>) -> Self {
        self.inner.rng = Some(source);
        self
    }
    /// Uses the platform [`OsRng`](crate::rng::OsRng) as this endpoint's
    /// entropy source: shorthand for `.rng(Arc::new(OsRng))`.
    ///
    /// Available on targets with an operating-system entropy source.
    #[cfg(any(unix, windows, all(target_arch = "wasm32", target_os = "unknown")))]
    pub fn os_rng(self) -> Self {
        self.rng(Arc::new(crate::rng::OsRng))
    }
    /// Install a cert chain + signing key **without** checking that the key
    /// belongs to the leaf certificate.
    ///
    /// Prefer [`try_identity`](Self::try_identity): a key/cert mismatch
    /// installed here is only detected by the *peer*, as a signature failure
    /// after a full round trip. This unchecked form exists for callers that
    /// already validated the pair (or hold a
    /// [`SigningKey::External`], which cannot be checked here).
    ///
    /// Installing over an existing identity (a second call, or a builder
    /// from [`Config::to_builder`]) drops what was bound to the old one, as
    /// [`replace_identity`](Self::replace_identity) does; set the new
    /// identity's staples after this call. A first
    /// install keeps those set earlier in the chain. Any
    /// [`private_key`](Self::private_key) signer always goes: this identity
    /// signs with `key`.
    pub fn identity(self, chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        self.install_identity(
            Identity {
                cert_chain: super::CertChain::new(chain),
                key,
            },
            None,
        )
    }
    /// Swap in `identity` and drop what was bound to the one it replaces:
    /// the stapled OCSP response, the stapled CRL and
    /// any [`private_key`](Self::private_key) signer. Unlike
    /// [`identity`](Self::identity) it drops them even when no identity was
    /// installed, since nothing says the fields inherited from the
    /// configuration belong to the new one.
    pub fn replace_identity(mut self, identity: Identity) -> Self {
        self.drop_identity_bindings();
        self.install_identity(identity, None)
    }
    /// The one place an identity is installed, with the signer that signs
    /// for it (`None` for an in-process key).
    fn install_identity(
        mut self,
        identity: Identity,
        signer: Option<Arc<dyn super::signer::HandshakeSigner>>,
    ) -> Self {
        if self.inner.identity.is_some() {
            self.drop_identity_bindings();
        }
        self.inner.identity = Some(identity);
        self.inner.signer = signer;
        self
    }
    fn drop_identity_bindings(&mut self) {
        self.inner.stapled_ocsp_response = None;
        self.inner.stapled_crl = None;
    }
    /// Install a cert chain + signing key, first verifying that `key` is the
    /// key `chain[0]` certifies.
    ///
    /// Fails with [`ConfigError::IdentityKeyMismatch`]
    /// when the key's public half differs from the leaf's
    /// `SubjectPublicKeyInfo` (compared as canonical SPKI, so `id-RSASSA-PSS`
    /// vs `rsaEncryption` and other encoding differences are immaterial), or
    /// with [`ConfigError::IdentityChainEmpty`] or [`ConfigError::IdentityLeaf`]
    /// when there is no leaf or it does not parse. A [`SigningKey::External`]
    /// holds no key material and is installed unchecked. See
    /// [`Identity::check_key_matches_leaf`].
    pub fn try_identity(self, chain: Vec<Vec<u8>>, key: SigningKey) -> Result<Self, ConfigError> {
        let identity = Identity::new(chain, key);
        identity.check_key_matches_leaf()?;
        Ok(self.install_identity(identity, None))
    }
    /// Install a cert chain + a transparent pluggable [`HandshakeSigner`](super::HandshakeSigner)
    /// (TPM/HSM or in-process via [`LocalSigner`][super::LocalSigner]).
    ///
    /// Requires a minimum version of TLS 1.3.
    /// The engine advertises `key.schemes()` and parks at the identity
    /// signature; [`super::Connection::drive`] then brokers the signature
    /// through `key` so the caller never hand-manages it.
    ///
    /// Performs no key/certificate consistency check; see
    /// [`try_private_key`](Self::try_private_key).
    ///
    /// Installing over an existing identity drops what was bound to the old
    /// one, as [`identity`](Self::identity) does.
    pub fn private_key(
        self,
        chain: Vec<Vec<u8>>,
        key: Arc<dyn super::signer::HandshakeSigner>,
    ) -> Self {
        let identity = Identity {
            cert_chain: super::CertChain::new(chain),
            key: SigningKey::External {
                schemes: key.schemes(),
            },
        };
        self.install_identity(identity, Some(key))
    }
    /// [`private_key`](Self::private_key) plus an up-front check that the
    /// signer's key is the one `chain[0]` certifies.
    ///
    /// The signer declares its public half through
    /// [`HandshakeSigner::public_key_spki`](super::HandshakeSigner::public_key_spki);
    /// when it does, the SPKI must parse (else
    /// [`ConfigError::SignerKey`]) and match the leaf's (else
    /// [`ConfigError::IdentityKeyMismatch`]; a missing or unparseable leaf is
    /// [`ConfigError::IdentityChainEmpty`] or [`ConfigError::IdentityLeaf`]).
    /// A signer that returns `None` (the trait default - a device that cannot
    /// read its public key back) is installed unchecked, exactly as
    /// `private_key` would; the mismatch then surfaces on the peer.
    pub fn try_private_key(
        self,
        chain: Vec<Vec<u8>>,
        key: Arc<dyn super::signer::HandshakeSigner>,
    ) -> Result<Self, ConfigError> {
        if let Some(spki) = key.public_key_spki() {
            // The endpoint's own key: parsed without the small-RSA floor
            // (it is never verified against, only compared with the leaf).
            let declared = crate::x509::AnyPublicKey::from_spki_der_with_rsa_policy(
                &spki,
                &crate::rsa::RsaPolicy::LEGACY,
            )
            .map_err(ConfigError::SignerKey)?;
            leaf_certifies(
                chain.first().ok_or(ConfigError::IdentityChainEmpty)?,
                &declared,
            )?;
        }
        Ok(self.private_key(chain, key))
    }
    /// Replace the trust anchors.
    pub fn roots(mut self, store: RootCertStore) -> Self {
        self.inner.roots = store;
        self
    }
    /// Set the DNS name or unbracketed IP address to verify against the
    /// server certificate. Only DNS names are sent as SNI. An empty or
    /// absent name is allowed only with certificate verification disabled.
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.pending_name = Some(name.into());
        self
    }
    /// ALPN protocols. Client: preferences. Server: accepted set in
    /// preference order.
    pub fn alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.inner.alpn_protocols = protocols;
        self
    }
    /// Restrict and order the accepted suites. Use
    /// [`SupportedCipherSuite::from_codepoint`] to decode IANA IDs. Only
    /// suites the engine also supports are offered, in this order; an empty
    /// intersection fails closed at [`build`](Self::build) with
    /// [`ConfigError::NoUsableCipherSuites`].
    ///
    /// A version that the list has no suite for is off, as if the version range
    /// left it out: a client does not offer it and a server does not serve it.
    /// See [`Config::cipher_suites`].
    pub fn cipher_suites(mut self, suites: &[SupportedCipherSuite]) -> Self {
        self.inner.cipher_suites = Some(suites.to_vec());
        self
    }
    /// Server: choose the cipher suite in the server's preference order
    /// (`true`, the default) or the client's (`false`). PHP's
    /// `honor_cipher_order` maps to this. See
    /// [`Config::prefer_server_cipher_order`].
    pub fn prefer_server_cipher_order(mut self, server_order: bool) -> Self {
        self.inner.prefer_server_cipher_order = server_order;
        self
    }
    /// TLS 1.3 client: the groups to send key shares for in the first
    /// ClientHello. A server that wants another group of the offer asks for it
    /// with a HelloRetryRequest, which costs a round trip.
    ///
    /// By default X25519MLKEM768 and P-384 are shared, as far as
    /// [`key_exchange_groups`](Self::key_exchange_groups) has them, or its first
    /// group if it has neither. A server may take any share it gets, so sharing
    /// X25519 or P-256 lets it choose them where it could do better.
    ///
    /// Every group has to be in the offer, or [`build`](Self::build) fails with
    /// [`ConfigError::KeyShareNotOffered`]. The order of the offer counts, not that
    /// of `groups`. With no groups the list is sent empty, so that every server
    /// has to ask.
    pub fn key_shares(mut self, groups: &[NamedGroup]) -> Self {
        self.inner.key_shares = Some(groups.to_vec());
        self
    }
    /// The key-exchange groups to use, best first, in place of the defaults:
    ///
    /// | | Client | Server |
    /// |---|---|---|
    /// | TLS 1.3 | X25519MLKEM768, P-384, X25519, P-256 | X25519MLKEM768, P-384, X25519 |
    /// | TLS 1.2 | P-384, X25519, P-256 | P-384, X25519 |
    ///
    /// A client offers all of them, and the server decides. A server takes its
    /// first one that the client supports, and in TLS 1.3 asks for a key share if
    /// the client sent none for it. A client that supports none is refused.
    ///
    /// TLS 1.2 uses those that it has, and is not offered or served if there are
    /// none. There the list of the *client* also limits the curves of certificates:
    /// one without P-256 cannot reach a server that has only a P-256 certificate.
    ///
    /// An empty list fails with [`ConfigError::NoUsableGroups`].
    pub fn key_exchange_groups(mut self, groups: &[NamedGroup]) -> Self {
        self.inner.key_exchange_groups = Some(groups.to_vec());
        self
    }
    /// Enable or disable peer-certificate chain validation.
    ///
    /// # Warning: disables ALL peer authentication
    ///
    /// Passing `false` turns off *every* X.509 check the client performs -
    /// chain-to-anchor validation, expiry, CRL/OCSP revocation, AND hostname
    /// / SAN matching - leaving the connection fully MITM-open. Use it only
    /// with out-of-band key pinning.
    pub(crate) fn verify_certificates(mut self, v: bool) -> Self {
        self.inner.server_auth = if v {
            ServerAuth::default()
        } else {
            ServerAuth::Dangerous
        };
        self
    }
    pub(crate) fn exempt_name(mut self) -> Self {
        self.inner.server_auth = self.inner.server_auth.exempt_name();
        self
    }
    /// Replace the signature-algorithm policy.
    pub fn signature_policy(mut self, p: SignaturePolicy) -> Self {
        self.inner.signature_policy = p;
        self
    }
    /// **Insecure, legacy interop only.** Lowers (or raises) the minimum RSA
    /// modulus size, in bits, that this endpoint's
    /// [`signature_policy`](Config#structfield.signature_policy) accepts for
    /// the peer's keys - certificate-chain signatures *and* the handshake
    /// signature (`CertificateVerify` / `ServerKeyExchange`) - on this
    /// `Config` only. Shorthand for
    /// `signature_policy(policy.with_min_rsa_bits(bits))` on the policy
    /// already installed, so call it *after* any
    /// [`signature_policy`](Self::signature_policy), which would replace it.
    ///
    /// The default floor is 2048 bits. RSA-1024 is within reach of
    /// well-funded attackers and anything smaller is broken outright; a
    /// value below 2048 exists only to talk to old devices and test
    /// fixtures (PHP/OpenSSL test suites still ship 1024-bit certificates).
    /// A value below 1024 also makes the peer-certificate parser accept RSA
    /// keys that small (down to `rsa::RsaPolicy::LEGACY`'s 256-bit floor),
    /// which it otherwise refuses outright; the floor given here is then
    /// what decides. Raising the floor (e.g. to 3072) is always safe.
    ///
    /// This controls peer verification. Local RSA private key imports still
    /// require at least 1024 bits.
    pub fn min_rsa_key_bits(mut self, bits: u32) -> Self {
        self.inner.signature_policy = self.inner.signature_policy.with_min_rsa_bits(bits);
        self
    }
    /// Decide which keys the issuers of the peer's certificates may have, for the
    /// chain of a server and that of a client alike. See [`IssuerPolicy`].
    ///
    /// It stays when the trust is replaced, and `SystemTrust` applies it to the
    /// path the system chose. Beside a
    /// [`platform_verifier`](Self::platform_verifier) only
    /// [`IssuerPolicy::accept_p256`] is possible. With certificate verification
    /// off it is not applied.
    pub fn issuer_policy(mut self, policy: IssuerPolicy) -> Self {
        self.inner.issuer_policy = policy;
        self
    }
    /// Install a CRL store consulted during chain validation.
    pub fn crls(mut self, store: CrlStore) -> Self {
        self.inner.crls = store;
        self
    }
    /// Set the client-authentication policy (server side).
    pub fn client_auth(mut self, auth: ClientAuth) -> Self {
        self.inner.client_auth = Some(auth);
        self
    }
    /// TLS 1.3 client: ask the server to staple a CRL to its certificate, off
    /// by default. The extension is this crate's own, so only a server of this
    /// crate with a [`stapled_crl`](Self::stapled_crl) answers. TLS 1.2 has no
    /// place for it.
    ///
    /// This is a request and no more: a server that sends none is accepted. The
    /// built-in verification counts one that is sent beside
    /// [`crls`](Self::crls), and refuses a server that passes every other check
    /// but sends one that cannot be read, with
    /// [`CertificateReason::StapledCrl`](super::CertificateReason::StapledCrl).
    pub fn request_stapled_crl(mut self, request: bool) -> Self {
        self.inner.request_stapled_crl = request;
        self
    }
    /// TLS 1.3 server: DER bytes of a CRL to staple to the leaf cert, for
    /// clients that [ask for one](Self::request_stapled_crl).
    ///
    /// [`build`](Self::build) refuses a CRL that [`CrlStore::add_der`] refuses
    /// or that does not fit the message. Whether the clients can use it (its
    /// issuer, its dates, its signature) is not checked here. A client that
    /// cannot, and has no other usable CRL of that issuer, refuses the
    /// certificates the issuer signed.
    pub fn stapled_crl(mut self, der: Vec<u8>) -> Self {
        self.inner.stapled_crl = Some(der);
        self
    }
    /// TLS 1.2 / 1.3 server: DER bytes of an OCSP response to staple to
    /// the leaf cert (RFC 6066 §8). The server only emits it when the
    /// client opted in by sending `status_request` in its ClientHello.
    pub fn stapled_ocsp_response(mut self, der: Vec<u8>) -> Self {
        self.inner.stapled_ocsp_response = Some(der);
        self
    }
    /// `record_size_limit` (RFC 8449) advertised on the wire.
    pub fn record_size_limit(mut self, n: RecordSizeLimit) -> Self {
        self.inner.record_size_limit = Some(n);
        self
    }
    /// RFC 7627 §5.3 - require the TLS 1.2 peer to negotiate Extended
    /// Master Secret. Default is `true`; flip to `false` only to
    /// interoperate with peers that predate RFC 7627 (most modern
    /// stacks already mandate EMS). Without EMS, keying material exporters
    /// are disabled.
    pub fn require_extended_master_secret(mut self, required: bool) -> Self {
        self.inner.require_extended_master_secret = required;
        self
    }
    /// Pin certificate and revocation checks to this instant.
    pub fn verification_time(mut self, t: Time) -> Self {
        self.inner.verification_time = Some(t);
        self
    }

    /// Registers a [`KeyLog`] sink that receives every traffic / master
    /// secret as the engine derives it. The format is NSS
    /// `SSLKEYLOGFILE`. Use [`super::WriterKeyLog`] for a ready-made
    /// implementation over any `std::io::Write`.
    pub fn key_log(mut self, sink: Arc<dyn KeyLog>) -> Self {
        self.inner.key_log = Some(sink);
        self
    }

    /// Installs a [`CertificateVerifier`] that can refuse the peer's
    /// certificate with an alert of its choosing. See
    /// [`Config::certificate_verifier`].
    pub fn certificate_verifier(mut self, verifier: Arc<dyn CertificateVerifier>) -> Self {
        self.inner.certificate_verifier = Some(verifier);
        self
    }

    /// Delegate server trust, time and revocation to a platform verifier.
    /// TLS checks leaf syntax, usage, SAN and proof of possession. This mode
    /// requires X.509, the default algorithm policy and no other trust inputs.
    /// The platform owns revocation checking. Nobody but the verifier knows the
    /// path it accepted, so an [`issuer_policy`](Self::issuer_policy) that refuses
    /// anything cannot be combined with it.
    ///
    /// Replaces an exemption set before. Under a later
    /// [`dangerously_accept_invalid_hostnames`](Self::dangerously_accept_invalid_hostnames)
    /// TLS no longer compares the SAN, and tells the verifier through
    /// [`PeerCertificates::name_exempt()`].
    pub fn platform_verifier(self, verifier: Arc<dyn CertificateVerifier>) -> Self {
        self.delegate(PlatformVerifier::Opaque(verifier))
    }
    pub(crate) fn delegate(mut self, verifier: PlatformVerifier) -> Self {
        self.inner.server_auth = ServerAuth::Platform(verifier, NameCheck::Required);
        self
    }

    /// Finalise the configuration, refusing one no connection could be built
    /// from. Rules that depend on the role (a server needs an identity) are
    /// checked when the connection is built.
    pub fn build(self) -> Result<Config, ConfigError> {
        let mut config = self.inner;
        if let Some(name) = self.pending_name {
            config.server_name = if name.is_empty() {
                None
            } else {
                Some(super::ReferenceName::parse(&name).ok_or(ConfigError::InvalidServerName)?)
            };
        }
        config.engines = Arc::default();
        config.versions()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::p384_key;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::vec;

    /// A self-signed leaf for `key`, as a one-element DER chain.
    fn chain_for(key: &BoxedEcdsaPrivateKey) -> Vec<Vec<u8>> {
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(key),
            &DistinguishedName::common_name("id.example"),
            &validity,
            1,
            false,
            &["id.example"],
        )
        .unwrap();
        vec![cert.to_der().to_vec()]
    }

    /// `try_identity` accepts the key the leaf certifies and rejects any
    /// other key with a distinct, config-time error (the mismatch used to be
    /// visible only as a signature failure on the peer).
    #[test]
    fn try_identity_rejects_key_that_does_not_match_leaf() {
        let right = p384_key(b"right");
        let wrong = p384_key(b"wrong");
        let chain = chain_for(&right);

        assert!(
            Config::builder()
                .try_identity(chain.clone(), SigningKey::Ecdsa(right.clone()))
                .is_ok()
        );
        let err = Config::builder()
            .try_identity(chain.clone(), SigningKey::Ecdsa(wrong.clone()))
            .err()
            .expect("mismatched key must be rejected");
        assert!(matches!(err, ConfigError::IdentityKeyMismatch), "{err:?}");

        // Same for the `Identity`-level check and for an empty / garbage chain.
        assert!(
            Identity::new(chain.clone(), SigningKey::Ecdsa(right))
                .check_key_matches_leaf()
                .is_ok()
        );
        assert!(matches!(
            Identity::new(chain, SigningKey::Ecdsa(wrong.clone())).check_key_matches_leaf(),
            Err(ConfigError::IdentityKeyMismatch)
        ));
        assert!(matches!(
            Identity::new(Vec::new(), SigningKey::Ecdsa(wrong.clone())).check_key_matches_leaf(),
            Err(ConfigError::IdentityChainEmpty)
        ));
        assert!(matches!(
            Identity::new(vec![vec![0x30, 0x00]], SigningKey::Ecdsa(wrong))
                .check_key_matches_leaf(),
            Err(ConfigError::IdentityLeaf(_))
        ));
        // An external key has nothing to compare and passes.
        assert!(
            Identity::new(
                vec![vec![0x30, 0x00]],
                SigningKey::External {
                    schemes: vec![SignatureScheme::ECDSA_SECP384R1_SHA384]
                }
            )
            .check_key_matches_leaf()
            .is_ok()
        );
    }

    /// `try_identity` accepts an ECDSA key on every curve the crate
    /// implements (P-256, P-384, P-521), each with its RFC 8446 code point.
    #[test]
    fn try_identity_accepts_nist_signing_keys() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"try-identity-curves", b"n", &[]);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let identity_for = |curve: CurveId, rng: &mut HmacDrbg<crate::hash::Sha256>| {
            let key = BoxedEcdsaPrivateKey::try_generate(curve, rng).unwrap();
            let cert = Certificate::self_signed_general(
                &CertSigner::Ecdsa(&key),
                &DistinguishedName::common_name("id.example"),
                &validity,
                1,
                false,
                &["id.example"],
            )
            .unwrap();
            (vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
        };
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let (chain, key) = identity_for(curve, &mut rng);
            assert!(
                Config::builder().try_identity(chain, key).is_ok(),
                "{curve:?} must be accepted"
            );
        }
    }

    /// `build` refuses a configuration no connection could use, with the
    /// reason, and the connection constructors refuse the same
    /// configuration written after `build`.
    #[test]
    fn build_refuses_unusable_configurations() {
        use super::super::{Connection, Error};
        let base = || Config::builder().os_rng().server_name("id.example");
        let mut roots = RootCertStore::new();
        roots
            .add_der(chain_for(&p384_key(b"root")).remove(0))
            .unwrap();
        let refused = [
            (
                base().versions(ProtocolVersion::TLSv1_1, ProtocolVersion::TLSv1_3),
                ConfigError::UnsupportedVersion,
            ),
            (
                base().versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2),
                ConfigError::InvertedVersions,
            ),
            (base().key_exchange_groups(&[]), ConfigError::NoUsableGroups),
            (base().cipher_suites(&[]), ConfigError::NoUsableCipherSuites),
            (
                base()
                    .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                    .cipher_suites(&[SupportedCipherSuite::EcdheRsaAes128GcmSha256]),
                ConfigError::NoUsableCipherSuites,
            ),
            (
                base().platform_verifier(Arc::new(Refuse)).roots(roots),
                ConfigError::PlatformVerifierConflict,
            ),
            (
                base()
                    .platform_verifier(Arc::new(Refuse))
                    .min_rsa_key_bits(1024),
                ConfigError::PlatformVerifierConflict,
            ),
            (
                base()
                    .platform_verifier(Arc::new(Refuse))
                    .certificate_verifier(Arc::new(Refuse)),
                ConfigError::PlatformVerifierConflict,
            ),
            // An identity is its certificate as much as its key, in both roles.
            (
                base().identity(Vec::new(), SigningKey::Ecdsa(p384_key(b"bare"))),
                ConfigError::IdentityChainEmpty,
            ),
            (
                base().identity(vec![Vec::new()], SigningKey::Ecdsa(p384_key(b"bare"))),
                ConfigError::IdentityChainEmpty,
            ),
            (
                base()
                    .min_version(ProtocolVersion::TLSv1_3)
                    .identity(Vec::new(), SigningKey::External { schemes: vec![] }),
                ConfigError::IdentityChainEmpty,
            ),
        ];
        for (builder, expected) in refused {
            assert_eq!(builder.build().err(), Some(expected));
        }

        let mut missing_rng = base().build().unwrap();
        missing_rng.edit(|c| c.rng = None);
        assert_eq!(
            Connection::client(&missing_rng).err(),
            Some(Error::Config(ConfigError::MissingEntropySource))
        );
        let mut inverted = base().build().unwrap();
        inverted.edit(|c| c.min_version = ProtocolVersion::TLSv1_3);
        inverted.edit(|c| c.max_version = ProtocolVersion::TLSv1_2);
        assert_eq!(
            Connection::client(&inverted).err(),
            Some(Error::Config(ConfigError::InvertedVersions))
        );
        assert_eq!(
            Connection::server(&base().build().unwrap()).err(),
            Some(Error::Config(ConfigError::MissingIdentity))
        );

        struct Refuse;
        impl CertificateVerifier for Refuse {
            fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), super::super::VerifierError> {
                Err(super::super::AlertDescription::BadCertificate.into())
            }
        }
    }

    #[test]
    fn external_signing_requires_tls13_for_both_roles() {
        use crate::tls::{Connection, Error, LocalSigner};
        let key = p384_key(b"external");
        let chain = chain_for(&key);
        let external =
            |schemes| Config::builder().identity(chain.clone(), SigningKey::External { schemes });
        let reason = || ConfigError::ExternalSigningRequiresTls13;
        for max in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            assert_eq!(
                external(vec![SignatureScheme::ECDSA_SECP384R1_SHA384])
                    .max_version(max)
                    .build()
                    .err(),
                Some(reason())
            );
            let plugin = Arc::new(LocalSigner::new(SigningKey::Ecdsa(key.clone())));
            assert_eq!(
                Config::builder()
                    .max_version(max)
                    .private_key(chain.clone(), plugin)
                    .build()
                    .err(),
                Some(reason())
            );
        }
        for schemes in [
            vec![],
            vec![SignatureScheme(0xffff)],
            vec![SignatureScheme(0x0401)],
            // Only a name now: nobody verifies it.
            vec![SignatureScheme::ED25519],
        ] {
            assert_eq!(
                external(schemes)
                    .min_version(ProtocolVersion::TLSv1_3)
                    .build()
                    .err(),
                Some(ConfigError::NoSigningScheme)
            );
        }
        let mut cfg = external(vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_SECP384R1_SHA384,
        ])
        .min_version(ProtocolVersion::TLSv1_3)
        .build()
        .unwrap();
        cfg.edit(|c| c.min_version = ProtocolVersion::TLSv1_2);
        assert_eq!(
            Connection::client(&cfg).err(),
            Some(Error::Config(reason()))
        );
        assert_eq!(
            Connection::server(&cfg).err(),
            Some(Error::Config(reason()))
        );
    }

    /// `try_private_key` checks the SPKI a `HandshakeSigner` declares
    /// (`LocalSigner` always does) and skips the check for a signer that
    /// declares none.
    #[test]
    fn try_private_key_checks_declared_spki() {
        use super::super::signer::{HandshakeSigner, LocalSigner, SignOp};
        let right = p384_key(b"right");
        let wrong = p384_key(b"wrong");
        let chain = chain_for(&right);

        let ok: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(SigningKey::Ecdsa(right)));
        assert!(Config::builder().try_private_key(chain.clone(), ok).is_ok());

        let bad: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(SigningKey::Ecdsa(wrong)));
        assert!(matches!(
            Config::builder().try_private_key(chain.clone(), bad).err(),
            Some(ConfigError::IdentityKeyMismatch)
        ));

        /// A device-style signer that cannot read its public key back.
        struct Opaque;
        impl HandshakeSigner for Opaque {
            fn schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::ECDSA_SECP384R1_SHA384]
            }
            fn start_sign(
                &self,
                _scheme: SignatureScheme,
                _message: &[u8],
                _entropy: &dyn EntropySource,
            ) -> Result<alloc::boxed::Box<dyn SignOp>, super::super::Error> {
                Err(super::super::Error::InappropriateState)
            }
        }
        let cfg = Config::builder()
            .min_version(ProtocolVersion::TLSv1_3)
            .try_private_key(chain, Arc::new(Opaque))
            .expect("a signer with no declared SPKI is installed unchecked")
            .build()
            .unwrap();
        assert!(cfg.signer.is_some());
    }

    /// An identity installed without a plugin never keeps the plugin of the
    /// one it replaces, on a fresh builder or one cloned from a config, and
    /// a replacement drops the state bound to the old identity.
    #[test]
    fn identity_replacement_drops_the_old_signer_and_bindings() {
        use super::super::signer::{HandshakeSigner, LocalSigner};
        let first = p384_key(b"first");
        let second = p384_key(b"second");
        let plugin: Arc<dyn HandshakeSigner> =
            Arc::new(LocalSigner::new(SigningKey::Ecdsa(first.clone())));
        let with_plugin = || {
            Config::builder()
                .min_version(ProtocolVersion::TLSv1_3)
                .private_key(chain_for(&first), Arc::clone(&plugin))
                .stapled_ocsp_response(vec![1, 2, 3])
        };
        let external = SigningKey::External {
            schemes: vec![SignatureScheme::ECDSA_SECP384R1_SHA384],
        };
        let by_identity = with_plugin().identity(chain_for(&second), external.clone());
        assert!(by_identity.inner.signer.is_none());
        assert!(by_identity.inner.stapled_ocsp_response.is_none());

        let by_try = with_plugin()
            .try_identity(chain_for(&second), SigningKey::Ecdsa(second.clone()))
            .unwrap();
        assert!(by_try.inner.signer.is_none());
        assert!(by_try.inner.stapled_ocsp_response.is_none());

        let cfg = with_plugin().build().unwrap();
        assert!(cfg.has_handshake_signer());
        let cloned = cfg.to_builder().identity(chain_for(&second), external);
        assert!(cloned.inner.signer.is_none());
        assert!(cloned.inner.stapled_ocsp_response.is_none());

        // A first install keeps what was set before it.
        let first_install = Config::builder()
            .stapled_ocsp_response(vec![1, 2, 3])
            .identity(chain_for(&second), SigningKey::Ecdsa(second));
        assert!(first_install.inner.stapled_ocsp_response.is_some());
    }
}

/// RFC 8449 protected plaintext limit from 64 through 16,385 bytes.
/// TLS 1.3 includes the inner content type. A connection that is for TLS 1.2 alone
/// announces 16,384 at most.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSizeLimit(u16);
impl RecordSizeLimit {
    pub fn new(bytes: u16) -> Result<Self, ConfigError> {
        if (64..=super::codec::extension::RECORD_SIZE_LIMIT_MAX).contains(&bytes) {
            Ok(Self(bytes))
        } else {
            Err(ConfigError::RecordSizeLimit)
        }
    }
    pub fn bytes(self) -> u16 {
        self.0
    }

    /// What to tell the peer in a message of `version` alone. TLS 1.2 has no inner
    /// content type to count, and more than its records hold may not be named
    /// (RFC 8449 §4). A hello for both versions names what TLS 1.3 allows.
    pub(crate) fn announced(self, version: ProtocolVersion) -> u16 {
        let inner = u16::from(version == ProtocolVersion::TLSv1_3);
        self.0
            .min(super::codec::extension::RECORD_SIZE_LIMIT_MAX - 1 + inner)
    }

    pub(crate) fn send_cap(self, version: ProtocolVersion) -> usize {
        let inner = usize::from(version == ProtocolVersion::TLSv1_3);
        (usize::from(self.0) - inner).min(super::codec::MAX_PLAINTEXT_FRAGMENT)
    }

    /// TLS 1.3 counts the entire inner plaintext, including any padding.
    pub(crate) fn accepts_inbound(self, version: ProtocolVersion, len: usize) -> bool {
        len <= self.send_cap(version) + usize::from(version == ProtocolVersion::TLSv1_3)
    }
}

#[test]
fn configured_limits() {
    for n in [0, 63, 16386, u16::MAX] {
        assert_eq!(RecordSizeLimit::new(n), Err(ConfigError::RecordSizeLimit));
    }
    for (version, min_cap, max_len) in [
        (ProtocolVersion::TLSv1_2, 64, 16384),
        (ProtocolVersion::TLSv1_3, 63, 16385),
    ] {
        let min = RecordSizeLimit::new(64).unwrap();
        assert_eq!(min.send_cap(version), min_cap);
        assert!(min.accepts_inbound(version, 64));
        assert!(!min.accepts_inbound(version, 65));
        let max = RecordSizeLimit::new(16385).unwrap();
        assert_eq!(usize::from(max.announced(version)), max_len);
        assert_eq!(min.announced(version), 64);
        assert_eq!(max.send_cap(version), 16384);
        assert!(max.accepts_inbound(version, max_len));
        assert!(!max.accepts_inbound(version, max_len + 1));
    }
}
