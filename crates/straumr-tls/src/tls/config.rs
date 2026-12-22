//! Shared TLS client and server configuration. Select a role at connection construction.

use crate::signature_registry::SignatureScheme;
use crate::tls::{CertTypePreference, SupportedCipherSuite};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::ec::{BoxedEcdsaPrivateKey, Ed25519PrivateKey};
use crate::rsa::BoxedRsaPrivateKey;
use crate::signature_registry::SignaturePolicy;

use super::groups::NamedGroup;
use super::keylog::KeyLog;
use super::pki::{CrlStore, RootCertStore};
use super::psk::{ExternalPsk, PskKeyExchangeMode};
use super::secret::Secret32;
use super::version::ProtocolVersion;
use crate::x509::Time;

use super::conn::ReplayWindow;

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
    /// Ed25519 key; signs `ed25519`. In TLS 1.2 it authenticates the
    /// `ECDHE_ECDSA` suites (RFC 8422 §2.2, §5.1.3).
    Ed25519(Ed25519PrivateKey),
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
    /// `0x0809` rsa_pss_pss_sha256, `0x0403` ecdsa_secp256r1_sha256, `0x0807`
    /// ed25519), most-preferred first. The endpoint signs with the first one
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
            SigningKey::Ed25519(k) => AnyPublicKey::Ed25519(k.public_key()),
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
    Platform(Arc<dyn CertificateVerifier>, NameCheck),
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
/// separately and cannot issue reusable client evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainStatus {
    Verified,
    Unchecked,
}

/// Supplies TLS certificate, ticket and replay-window timestamps.
/// Share the same clock among connections sharing a replay window.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch, or `None` if wall time is unavailable.
    fn unix_seconds(&self) -> Option<u64>;

    /// A monotonically advancing timestamp for replay-window expiry.
    fn monotonic(&self) -> std::time::Instant;
}

/// The operating system's wall and monotonic clocks.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_seconds(&self) -> Option<u64> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs())
    }

    fn monotonic(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}

/// Configuration for TLS 1.2 and TLS 1.3. Use [Config::builder] to configure a peer.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// Clock for built-in certificate verification, tickets and replay expiry.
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

    // ---- Client-side ----
    /// The client's reference identity. Only DNS names are sent in SNI.
    pub(crate) server_name: Option<super::ReferenceName>,
    pub(crate) server_auth: ServerAuth,
    /// Optional fixed time for built-in certificate validity checks
    /// (`notBefore`/`notAfter`), including mTLS. Otherwise use [`Self::clock`].
    ///
    /// Ticket lifetimes always use [`Self::clock`].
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
    /// TLS 1.2 / TLS 1.3 session-ticket key. `None` = no tickets
    /// issued.
    /// Wiped when the `Config` is dropped (see [`Secret32`]).
    /// Ignored when client authentication is configured.
    pub(crate) ticket_key: Option<Secret32>,
    /// Server: seconds a session ticket stays good, on both versions. It is
    /// the lifetime the TLS 1.3 `NewSessionTicket` advertises (and the TLS
    /// 1.2 lifetime hint), and the age past which the server refuses a
    /// ticket it issued. Two hours by default; 1 to 604800 (seven days, RFC
    /// 8446 §4.6.1), validated by [`TicketLifetime::new`].
    /// Clients here keep a TLS 1.2 session for at most a day whatever the
    /// server says.
    pub(crate) ticket_lifetime: TicketLifetime,
    /// Cap on bytes the server accepts as 0-RTT early data. `None` disables 0-RTT.
    pub(crate) max_early_data_size: Option<core::num::NonZeroU32>,
    /// 0-RTT replay window (TLS 1.3 server). `None` = the process-wide
    /// [`ReplayWindow::shared`]; there is no way to skip the check.
    pub(crate) replay_window: Option<ReplayWindow>,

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
    /// the enabled versions is fine - versions with no matching suite simply
    /// cannot be negotiated. TLS 1.3 and 1.2 are both covered (mix 0x13xx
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
    /// A version-spanning TLS server whose list names suites of only one of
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
    /// this field. Either way only suites both sides accept can be chosen;
    /// a resumption still prefers the suite its ticket was issued under, so
    /// that 0-RTT stays possible.
    pub(crate) prefer_server_cipher_order: bool,
    /// TLS 1.3 initial key shares. By default, X25519MLKEM768, X25519 and
    /// P-256 are sent. A server may request P-384 with HelloRetryRequest.
    pub(crate) key_shares: Option<Vec<NamedGroup>>,
    /// The (EC)DHE / hybrid key-exchange groups this endpoint uses, in
    /// preference order. `None` (the default) is the groups of
    /// [`NamedGroup::ALL`], in that order.
    ///
    /// TLS 1.3 clients advertise these groups in order. Servers select a shared
    /// group or request a retry. TLS 1.2 uses X25519, P-256 and P-384.
    pub(crate) key_exchange_groups: Option<Vec<NamedGroup>>,
    /// `record_size_limit` extension (RFC 8449). `None` = library default.
    pub(crate) record_size_limit: Option<RecordSizeLimit>,
    /// Require Extended Master Secret in TLS 1.2 (default). Setting this
    /// to false permits full handshakes with legacy peers. Connections
    /// without EMS cannot resume or export keying material.
    pub(crate) require_extended_master_secret: bool,

    // ---- RFC 7250 raw public keys (TLS 1.3 and TLS 1.2) ----
    /// Server-cert-type preference list offered in the `server_certificate_type`
    /// extension (RFC 7250 §3). Default `[0]` (X.509 only) leaves the extension
    /// off the wire. Set to e.g. `[2]` (RawPublicKey only) or `[2, 0]`
    /// (prefer RawPublicKey, accept X.509) to negotiate raw public keys.
    ///
    /// On the client side: the order is the client's preference. On the
    /// server side: this is the server's accept-set; selection picks the
    /// highest-priority client offer that the server also accepts. Empty preferences default to X.509.
    pub(crate) server_cert_type_preference: CertTypePreference,
    /// Client-cert-type preference list for `client_certificate_type` (mTLS).
    /// Wire encoding and defaults mirror `server_cert_type_preference`.
    pub(crate) client_cert_type_preference: CertTypePreference,
    /// Bare `SubjectPublicKeyInfo` DER for THIS endpoint to send as the single
    /// `CertificateEntry` body (TLS 1.3) or as the whole `Certificate` body
    /// (TLS 1.2, RFC 7250 §3) when `RawPublicKey` is the negotiated cert type
    /// - the server's identity for the `server_certificate_type` path
    ///   (§4.2), or the client's identity for the mTLS
    ///   `client_certificate_type` path (§4.4). MUST correspond to the signing
    ///   key (the server identity / the client `identity`). When `RawPublicKey`
    ///   is advertised but this is unset, the endpoint falls back to its X.509
    ///   chain.
    pub(crate) raw_public_key_spki: Option<Vec<u8>>,
    /// Client: allowlist of bare `SubjectPublicKeyInfo` DER bytes accepted
    /// as the server's raw public key. When `RawPublicKey` is negotiated,
    /// the server's CertificateEntry body must constant-time match one of
    /// these entries - there is no X.509 PKI to fall back on, so trust must
    /// be established out-of-band. Hostname verification is skipped under
    /// RawPublicKey. The allowlist decides alone: neither disabling
    /// certificate checks nor a certificate verifier changes what it
    /// accepts, and a client that offers `RawPublicKey` without one is
    /// refused when the connection is built. On TLS 1.2 (and a
    /// version-spanning connection that negotiates 1.2) the same allowlist
    /// authenticates the server exactly as on TLS 1.3, and a
    /// `server_cert_type_preference` without `X509` fails closed against a
    /// server that does not negotiate raw public keys.
    pub(crate) expected_raw_public_keys: Vec<Vec<u8>>,
    /// Server: allowlist of bare `SubjectPublicKeyInfo` DER bytes accepted
    /// as a *client's* identity when `RawPublicKey` is the negotiated
    /// `client_certificate_type` (mTLS, RFC 7250 §4.4). A raw key has no
    /// chain to validate, so this list is the entire trust root for that
    /// path; while it is empty the server never negotiates `RawPublicKey`
    /// for the client direction.
    pub(crate) expected_client_raw_public_keys: Vec<Vec<u8>>,

    // ---- TLS 1.3 key exchange (RFC 8446 §4.1.4) ----
    /// Server preference for the (EC)DHE group used in key exchange.
    /// When `Some(g)` and the client's `ClientHello` advertised `g` in
    /// `supported_groups` but did NOT include a `key_share` entry for
    /// it, the server emits a HelloRetryRequest (RFC 8446 §4.1.4)
    /// asking the client to retry with a share for `g`. When `None`
    /// (the default), the server takes the first group it accepts from
    /// the client's `key_share` and never emits HRR.
    ///
    /// Typical use is to bias clients toward a PQ-hybrid group
    /// (e.g. [`NamedGroup::X25519MlKem768`]) without giving up the
    /// freedom to negotiate non-PQ groups when the client truly cannot
    /// offer one.
    ///
    /// Inert on the client side and outside TLS 1.3.
    pub(crate) preferred_key_exchange_group: Option<NamedGroup>,

    // ---- Observability ----
    /// Optional sink receiving every traffic / master secret as it is
    /// derived (NSS `SSLKEYLOGFILE` format). When `None`, secrets stay
    /// internal to the engine. Used to feed Wireshark / NSS-format key
    /// logs.
    pub(crate) key_log: Option<Arc<dyn KeyLog>>,

    /// Optional entropy source for all randomness this endpoint draws (server
    /// random, ephemeral ECDHE / ML-KEM key shares, RSA-PSS salts,
    /// session-ticket nonces). Shared (`Arc`) across every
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

    /// Client: a session captured from a previous handshake
    /// ([`super::Connection::take_session`]) to attempt resumption on the next
    /// connection. Installed via [`ConfigBuilder::resumption_session`]; a
    /// session whose TLS version doesn't match the negotiated engine is
    /// ignored. `None` (default) starts a full handshake.
    pub(crate) resumption: Option<super::ResumptionSession>,

    // ---- TLS 1.3 pre-shared keys (RFC 8446 §4.2.9, §4.2.11) ----
    /// The key-exchange modes a TLS 1.3 PSK - a resumption ticket or an
    /// [`external PSK`](Self::external_psks) - may be used with (RFC 8446
    /// §4.2.9). The default is [`PskDheKe`](PskKeyExchangeMode::PskDheKe)
    /// alone.
    ///
    /// Client: the modes advertised in `psk_key_exchange_modes`. A
    /// ServerHello that selects a PSK in a mode not listed here aborts the
    /// handshake with `illegal_parameter` - in particular, unless
    /// [`PskKe`](PskKeyExchangeMode::PskKe) is listed, a ServerHello
    /// without a `key_share` is never accepted.
    ///
    /// Server: the modes it is willing to select, in ITS preference order;
    /// the first one the client also advertised is used. A PSK is never
    /// accepted in a mode the client did not advertise, and no
    /// NewSessionTicket is sent to a client that advertised none of the
    /// modes listed here (§4.2.9: it could not use the ticket).
    ///
    /// **[`PskKe`](PskKeyExchangeMode::PskKe) gives up forward secrecy**:
    /// the PSK is then the only secret in the key schedule, so its later
    /// disclosure - or that of the server's [`ticket_key`](Self::ticket_key)
    /// - opens every recorded connection made with it. See
    ///   [`PskKeyExchangeMode`]. An empty list turns PSKs off altogether: the
    ///   client offers none and advertises no mode, the server accepts none
    ///   and issues no tickets.
    ///
    /// Applies to TLS 1.3. TLS 1.2 tickets have no such modes.
    pub(crate) psk_modes: Vec<PskKeyExchangeMode>,
    /// Pre-shared keys provisioned out of band (RFC 8446 §4.2.11, RFC
    /// 9257), installed with [`ConfigBuilder::external_psk`]. Empty by
    /// default.
    ///
    /// Client: every key whose hash goes with an offered cipher suite is
    /// offered in `pre_shared_key` (after the resumption ticket, if any; at
    /// most 8 of them). When the server selects one, the handshake is
    /// authenticated by that key and no certificate is exchanged; when it
    /// selects none, the handshake is an ordinary certificate handshake,
    /// verified against [`roots`](Self::roots) as usual - a client that
    /// must not fall back to certificates leaves `roots` empty.
    ///
    /// Server: a ClientHello offering one of these identities with a valid
    /// binder is served a PSK handshake, in one of the
    /// [`psk_modes`](Self::psk_modes). A known identity with a wrong binder
    /// aborts with `decrypt_error` (§4.2.11). A server may be configured
    /// with external PSKs and no [`identity`](Self::identity) at all,
    /// provided it is pinned to TLS 1.3: it then refuses
    /// (`handshake_failure`) every client that offers no acceptable PSK. A
    /// PSK handshake carries no client certificate, so a server whose
    /// [`client_auth`](Self::client_auth) *requires* one accepts no
    /// external PSK.
    ///
    /// No 0-RTT data is sent or accepted under an external PSK, and the RFC
    /// 9258 importer interface is not implemented: a key is used with the
    /// one hash it was provisioned with.
    ///
    /// Applies to TLS 1.3 only.
    pub(crate) external_psks: Vec<ExternalPsk>,

    /// A caller-supplied check of the peer's X.509 certificate chain, run
    /// during the handshake after the built-in checks, which can reject the
    /// peer with a fatal alert of its choosing (`unknown_ca`,
    /// `access_denied`, ...). See [`CertificateVerifier`]. `None` (the
    /// default) runs only the built-in verification.
    ///
    /// Client role: called with the server's chain on every full handshake,
    /// even when built-in verification is disabled. For delegated trust
    /// use [`ConfigBuilder::platform_verifier`]. Server role: called with a client's chain under
    /// [`client_auth`](Self::client_auth) once it validated against the
    /// client-auth roots. Not called for an RFC 7250 raw public key, which
    /// only its pin can authenticate, for a resumed session or an external
    /// PSK (no certificate is exchanged), or when the peer sent no
    /// certificate.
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
    pub(crate) plan: std::sync::OnceLock<Result<VersionPlan, ConfigError>>,
    pub(crate) server13: std::sync::OnceLock<Result<Arc<super::conn::ServerConfig>, super::Error>>,
    pub(crate) server12:
        std::sync::OnceLock<Result<Arc<super::conn::ServerConfig12>, super::Error>>,
    /// Without the resumption session, which each connection adds itself.
    pub(crate) client13: std::sync::OnceLock<super::conn::ClientConfig>,
    pub(crate) client12: std::sync::OnceLock<super::conn::ClientConfig12>,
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
            ticket_key: None,
            ticket_lifetime: TicketLifetime::default(),
            max_early_data_size: None,
            replay_window: None,
            alpn_protocols: Vec::new(),
            cipher_suites: None,
            prefer_server_cipher_order: true,
            key_shares: None,
            key_exchange_groups: None,
            record_size_limit: None,
            require_extended_master_secret: true,
            server_cert_type_preference: CertTypePreference::default(), // X.509 only.
            client_cert_type_preference: CertTypePreference::default(),
            raw_public_key_spki: None,
            expected_raw_public_keys: Vec::new(),
            expected_client_raw_public_keys: Vec::new(),
            preferred_key_exchange_group: None,
            key_log: None,
            #[cfg(any(unix, windows, all(target_arch = "wasm32", target_os = "unknown")))]
            rng: Some(Arc::new(crate::rng::OsRng)),
            #[cfg(not(any(unix, windows, all(target_arch = "wasm32", target_os = "unknown"))))]
            rng: None,
            signer: None,
            resumption: None,
            psk_modes: alloc::vec![PskKeyExchangeMode::PskDheKe],
            external_psks: Vec::new(),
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

    /// Whether a session-ticket key is installed.
    ///
    /// This includes keys retained for rotation when client authentication
    /// disables session tickets.
    pub fn has_ticket_key(&self) -> bool {
        self.ticket_key.is_some()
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
    pub(crate) fn plan(&self) -> Result<VersionPlan, ConfigError> {
        self.engines.plan.get_or_init(|| self.validate()).clone()
    }

    pub(crate) fn spans_tls12_and_tls13(&self) -> bool {
        self.version_plan()
            .is_ok_and(|plan| plan.admitted == Versions::Both)
    }

    /// Which versions this configuration speaks: the one rule behind
    /// [`validate`](Self::validate) and both roles' engine picks.
    pub(crate) fn version_plan(&self) -> Result<VersionPlan, ConfigError> {
        let supported = |v| matches!(v, ProtocolVersion::TLSv1_2 | ProtocolVersion::TLSv1_3);
        if !supported(self.min_version) || !supported(self.max_version) {
            return Err(ConfigError::UnsupportedVersion);
        }
        if version_rank(self.min_version) > version_rank(self.max_version) {
            return Err(ConfigError::InvertedVersions);
        }
        let tls12 = self.min_version == ProtocolVersion::TLSv1_2;
        let tls13 = self.max_version == ProtocolVersion::TLSv1_3;
        // A hybrid-only client must not advertise a TLS 1.2 fallback.
        if self.key_exchange_groups.as_ref().is_some_and(Vec::is_empty) {
            return Err(ConfigError::NoUsableGroups);
        }
        let suites = self.cipher_suites.as_deref();
        let usable13 = tls13 && super::crypto::restriction_allows(suites, ProtocolVersion::TLSv1_3);
        let usable12 = tls12 && super::crypto::restriction_allows(suites, ProtocolVersion::TLSv1_2);
        if !usable12 && !usable13 {
            return Err(ConfigError::NoUsableCipherSuites);
        }
        let groups12 = self.key_exchange_groups.as_deref().is_none_or(|groups| {
            groups
                .iter()
                .any(|g| super::codec::NamedGroup::TLS12.contains(&g.to_wire()))
        });
        let usable = Versions::from_flags(usable12 && groups12, usable13)
            .ok_or(ConfigError::NoUsableGroups)?;
        Ok(VersionPlan {
            admitted: Versions::from_flags(tls12 && groups12, tls13)
                .ok_or(ConfigError::NoUsableGroups)?,
            usable,
        })
    }

    /// Whether a server could be trusted through something other than an
    /// X.509 chain checked by the built-in or platform verifier: a
    /// server-certificate preference beyond X.509, pinned raw public keys,
    /// external PSKs or a caller verifier. Configured inputs, whether or not
    /// a handshake ever negotiates them. Platform mode is not among them: it
    /// is what the platform conflict check and resumption ask about
    /// separately.
    ///
    /// Any new way to trust a raw key needs an explicit configuration
    /// option and must count here. A resumed handshake presents no raw
    /// key to check against that policy.
    pub(crate) fn server_trust_has_alternates(&self) -> bool {
        !self.server_cert_type_preference.is_x509_only()
            || !self.expected_raw_public_keys.is_empty()
            || !self.external_psks.is_empty()
            || self.certificate_verifier.is_some()
    }

    /// Checks every rule that holds for this configuration whatever role it
    /// is later used in. [`ConfigBuilder::build`] runs it, and records the
    /// verdict for the connection constructors through [`plan`](Self::plan).
    pub(crate) fn validate(&self) -> Result<VersionPlan, ConfigError> {
        let plan = self.version_plan()?;
        if self
            .key_exchange_groups
            .iter()
            .flatten()
            .chain(self.key_shares.iter().flatten())
            .chain(self.preferred_key_exchange_group.iter())
            .any(|g| !NamedGroup::ALL.contains(g))
        {
            return Err(ConfigError::UnsupportedGroup);
        }
        if let Some(id) = &self.identity {
            plan.check_signing(id, self.min_version)?;
        }
        if self.rng.is_none() {
            return Err(ConfigError::MissingEntropySource);
        }
        if self.server_auth.runs_own_verifier()
            && (self.server_trust_has_alternates()
                || !self.roots.is_empty()
                || self.roots.distrust_identities().next().is_some()
                || !self.crls.is_empty()
                || self.verification_time.is_some()
                || !self.signature_policy.is_modern())
        {
            return Err(ConfigError::PlatformVerifierConflict);
        }
        // Nor does a platform verifier look at a stapled CRL. Not one of the
        // alternates above: those also rule out resumption.
        if self.server_auth.runs_own_verifier()
            && self.request_stapled_crl
            && plan.admitted != Versions::Tls12
        {
            return Err(ConfigError::PlatformVerifierConflict);
        }
        // The clients that ask would refuse the server over a CRL they cannot
        // read, so it fails here. Size first: it bounds what is parsed.
        if plan.usable != Versions::Tls12 {
            let crl = self.stapled_crl.as_deref();
            if !super::codec::extension::staples_fit(self.stapled_ocsp_response.as_deref(), crl) {
                return Err(ConfigError::StaplesTooLarge);
            }
            if let Some(crl) = crl {
                CrlStore::from_staple(crl).map_err(ConfigError::StapledCrl)?;
            }
        }
        Ok(plan)
    }
}

/// A set of protocol versions, never empty.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Versions {
    Tls12,
    Tls13,
    Both,
}

impl Versions {
    fn from_flags(tls12: bool, tls13: bool) -> Option<Self> {
        match (tls12, tls13) {
            (true, true) => Some(Versions::Both),
            (true, false) => Some(Versions::Tls12),
            (false, true) => Some(Versions::Tls13),
            (false, false) => None,
        }
    }
}

/// The versions a [`Config`] speaks, from [`Config::version_plan`].
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) struct VersionPlan {
    /// What the version range and group restriction admit. A client offers all of it:
    /// it speaks first, and a restriction lacking one version's suites only
    /// means that version is never negotiated.
    pub(crate) admitted: Versions,
    /// Of those, the versions the cipher-suite restriction leaves a suite
    /// for. A server, which picks the version, serves only these (OpenSSL
    /// likewise disables TLS 1.3 when no 1.3 suite is configured).
    pub(crate) usable: Versions,
}

impl VersionPlan {
    fn check_signing(self, id: &Identity, minimum: ProtocolVersion) -> Result<(), ConfigError> {
        // Clients offer the admitted range even with a suite restriction.
        // No 1.2 engine may be built with a key that requires suspension.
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
        if (self.usable != Versions::Tls13 && !supports(ProtocolVersion::TLSv1_2))
            || (self.usable != Versions::Tls12 && !supports(ProtocolVersion::TLSv1_3))
        {
            return Err(ConfigError::NoSigningScheme);
        }
        Ok(())
    }
}

/// A [`Config`] that cannot be used, refused by [`ConfigBuilder::build`]
/// and by the connection constructors (as
/// [`Error::Config`](super::Error::Config)).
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
    /// A key-exchange group, key share or preferred group is not one of
    /// [`NamedGroup::ALL`].
    UnsupportedGroup,
    /// [`Config::key_exchange_groups`] leaves no usable group for the enabled versions.
    NoUsableGroups,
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
    /// [`Config::ticket_lifetime`] is zero or longer than seven days.
    TicketLifetime,
    /// A record limit outside the RFC 8449 bounds.
    RecordSizeLimit,
    /// [`ConfigBuilder::platform_verifier`] delegates trust to the platform,
    /// and something else that decides trust is also configured: roots,
    /// distrust entries, CRLs, a pinned verification time, a non-default
    /// signature policy, a certificate verifier, raw public keys, external
    /// PSKs or, where TLS 1.3 is offered, a request for a stapled CRL.
    PlatformVerifierConflict,
    /// A server role was asked for without an identity, and the
    /// configuration is not a TLS 1.3 server serving external PSKs only.
    MissingIdentity,
    /// A client role was asked for that accepts a raw public key from the
    /// server ([`ConfigBuilder::server_cert_type_preference`]), without
    /// naming one ([`ConfigBuilder::add_expected_raw_public_key`]).
    MissingRawPublicKeyPin,
    /// [`ConfigBuilder::stapled_crl`] is no CRL a client of this crate would
    /// read, and why not.
    StapledCrl(super::StoreError),
    /// The stapled CRL and OCSP response do not fit into the leaf's extensions
    /// in a TLS 1.3 `Certificate` message: 65535 bytes, with 4 bytes of
    /// framing for the CRL and 8 for the response.
    StaplesTooLarge,
    /// The [`Identity`] whose key was to be checked has no certificate.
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
            ConfigError::UnsupportedGroup => "unsupported key-exchange group",
            ConfigError::NoUsableGroups => "no usable key-exchange group",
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
            ConfigError::TicketLifetime => "ticket_lifetime must be 1 s to 7 days",
            ConfigError::PlatformVerifierConflict => {
                "a platform verifier cannot be combined with other trust settings"
            }
            ConfigError::MissingIdentity => {
                "a server needs an identity (or external PSKs on TLS 1.3)"
            }
            ConfigError::MissingRawPublicKeyPin => {
                "a client that offers raw public keys needs the keys to expect"
            }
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
    /// Supplies the clock used for certificate validity and resumption.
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
    /// identity's staples and raw public key after this call. A first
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
    /// the stapled OCSP response, the stapled CRL, the raw public key and
    /// any [`private_key`](Self::private_key) signer. Unlike
    /// [`identity`](Self::identity) it drops them even when no identity was
    /// installed, since nothing says the fields inherited from the
    /// configuration belong to the new one (an identity-less PSK server's
    /// first reload, say).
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
        self.inner.raw_public_key_spki = None;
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
    /// Client: send `key_share` entries only for these groups in the first
    /// ClientHello, leaving the rest of the offer to a HelloRetryRequest.
    /// See [`Config::key_shares`].
    pub fn key_shares(mut self, groups: &[NamedGroup]) -> Self {
        self.inner.key_shares = Some(groups.to_vec());
        self
    }
    /// Restrict the key-exchange groups (client offer / server accept-set),
    /// in preference order. See [`Config::key_exchange_groups`].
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
    ///
    /// A resumed handshake brings no new CRL, though the request goes out with
    /// an offered session too. The CRL the session came with, if any, is
    /// checked again before the session is offered, under the trust configured
    /// then and even with this option off.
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
    /// TLS 1.2 / 1.3 server: session-ticket / NewSessionTicket key (a
    /// `[u8; 32]` or a [`Secret32`]).
    pub fn ticket_key(mut self, key: impl Into<Secret32>) -> Self {
        self.inner.ticket_key = Some(key.into());
        self
    }
    /// TLS 1.2 / 1.3 server: seconds an issued ticket stays good. See
    /// [`Config::ticket_lifetime`].
    pub fn ticket_lifetime(mut self, seconds: TicketLifetime) -> Self {
        self.inner.ticket_lifetime = seconds;
        self
    }
    /// TLS 1.3 server: 0-RTT max early data size (early data comes only on
    /// a resumption, so it also needs a [`Self::ticket_key`]).
    ///
    /// 0-RTT data is replayable. The server enforces the RFC 8446 §8.2
    /// ticket-age freshness window (~10 s), which bounds the replay
    /// exposure in time, and refuses a binder already in its replay window
    /// inside it: the process-wide window, or [`Self::replay_window`].
    /// Servers in other processes or on other hosts that accept the same
    /// ticket key share no window, so act on early data only when doing so
    /// is idempotent.
    ///
    /// The freshness window needs a clock that advances. With a pinned
    /// [`Self::verification_time`] the server neither advertises nor
    /// accepts early data, replay window or not: every 0-RTT flight falls
    /// back to the 1-RTT handshake.
    pub fn max_early_data(mut self, max: u32) -> Self {
        self.inner.max_early_data_size = core::num::NonZeroU32::new(max);
        self
    }
    /// TLS 1.3 server: the anti-replay set for 0-RTT, in place of the
    /// process-wide one every server otherwise shares. Every configuration
    /// that accepts the same ticket key must use the same window.
    pub fn replay_window(mut self, window: ReplayWindow) -> Self {
        self.inner.replay_window = Some(window);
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
    /// stacks already mandate EMS). Without EMS, only a full handshake
    /// is allowed. Tickets and keying material exporters are disabled.
    pub fn require_extended_master_secret(mut self, required: bool) -> Self {
        self.inner.require_extended_master_secret = required;
        self
    }
    /// Sets the `server_certificate_type` preference list (RFC 7250). On the
    /// client side this is the ordered list offered; on the server it is the
    /// accept-set. Empty preferences default to X.509. To switch a server to
    /// raw public keys, combine with [`raw_public_key_spki`](Self::raw_public_key_spki).
    pub fn server_cert_type_preference(mut self, prefs: CertTypePreference) -> Self {
        self.inner.server_cert_type_preference = prefs;
        self
    }
    /// Sets the `client_certificate_type` preference list (RFC 7250) for
    /// mTLS scenarios. Same semantics as
    /// [`server_cert_type_preference`](Self::server_cert_type_preference).
    pub fn client_cert_type_preference(mut self, prefs: CertTypePreference) -> Self {
        self.inner.client_cert_type_preference = prefs;
        self
    }
    /// Server: sets the bare `SubjectPublicKeyInfo` DER to send as the
    /// `CertificateEntry` body when `RawPublicKey` is the negotiated
    /// server-cert type (RFC 7250 §4.2). Combine with
    /// a preference including `CertType::RawPublicKey` and an
    /// [`identity`](Self::identity) whose signing key matches this SPKI.
    pub fn raw_public_key_spki(mut self, spki_der: Vec<u8>) -> Self {
        self.inner.raw_public_key_spki = Some(spki_der);
        self
    }
    /// Client: appends an accepted bare `SubjectPublicKeyInfo` DER to the
    /// allowlist (RFC 7250 §4.2). When `RawPublicKey` is negotiated, the
    /// server's CertificateEntry body must constant-time match one of these
    /// entries. There is no PKI fallback under RawPublicKey, so this list
    /// is the entire trust root, whatever is configured for certificates. A
    /// client that offers `RawPublicKey` without an entry is
    /// [`ConfigError::MissingRawPublicKeyPin`].
    ///
    /// No name is compared: every server this configuration reaches, also
    /// through [`Config::with_server_name`], may present any of the keys. And
    /// an entry says nothing about a server that picks X.509 where that was
    /// offered too. Its chain is held to what is configured for certificates.
    pub fn add_expected_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.inner.expected_raw_public_keys.push(spki_der);
        self
    }
    /// Server: appends an accepted bare `SubjectPublicKeyInfo` DER to the
    /// allowlist of *client* raw public keys (mTLS, RFC 7250 §4.4). A client
    /// `Certificate` carrying a raw key is accepted only if it constant-time
    /// matches one of these entries. While the list is empty the server
    /// refuses to negotiate `RawPublicKey` for the client direction, since
    /// there would be nothing to authenticate the key against.
    pub fn add_expected_client_raw_public_key(mut self, spki_der: Vec<u8>) -> Self {
        self.inner.expected_client_raw_public_keys.push(spki_der);
        self
    }
    /// Pin certificate and revocation checks to this instant. This disables
    /// server early data. Ticket age and expiry still use [`Self::clock`].
    pub fn verification_time(mut self, t: Time) -> Self {
        self.inner.verification_time = Some(t);
        self
    }

    /// Server: prefer this (EC)DHE group when the client advertises it
    /// in `supported_groups` but did not pre-share a key for it. The
    /// server emits a HelloRetryRequest (RFC 8446 §4.1.4) asking the
    /// client to retry with a share for `group`. When the preferred
    /// group is not in the client's `supported_groups`, the server
    /// falls back silently to its normal first-match selection.
    ///
    /// Example: prefer the PQ-hybrid `X25519MLKEM768` but accept
    /// classic groups when the client is unable to offer it.
    ///
    /// Inert on the client side and outside TLS 1.3.
    pub fn preferred_key_exchange_group(mut self, group: NamedGroup) -> Self {
        self.inner.preferred_key_exchange_group = Some(group);
        self
    }

    /// Client: prime the next handshake to attempt session resumption using a
    /// [`ResumptionSession`](super::ResumptionSession) captured from a previous
    /// connection via [`super::Connection::take_session`]. TLS 1.3 resumes via
    /// PSK (RFC 8446 §2.2); TLS 1.2 via an RFC 5077 ticket. A session whose
    /// version does not match the negotiated engine is ignored, so this is safe
    /// to set even when the version is not pinned.
    pub fn resumption_session(mut self, session: super::ResumptionSession) -> Self {
        self.inner.resumption = Some(session);
        self
    }

    /// TLS 1.3: the PSK key-exchange modes allowed, replacing the default
    /// (`psk_dhe_ke` only). See [`Config::psk_modes`] - and
    /// [`PskKeyExchangeMode`] for what listing `psk_ke` costs: **no forward
    /// secrecy** for the connections that use it.
    pub fn psk_modes(mut self, modes: &[PskKeyExchangeMode]) -> Self {
        self.inner.psk_modes = modes.to_vec();
        self
    }
    /// TLS 1.3: adds a pre-shared key provisioned out of band (RFC 8446
    /// §4.2.11). See [`Config::external_psks`] for how each role uses it and
    /// [`ExternalPsk`] for what the key must be (high-entropy, one per pair
    /// of peers).
    pub fn external_psk(mut self, psk: ExternalPsk) -> Self {
        self.inner.external_psks.push(psk);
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
    /// Client tickets are disabled and the platform owns revocation checking.
    ///
    /// Replaces an exemption set before. Under a later
    /// [`dangerously_accept_invalid_hostnames`](Self::dangerously_accept_invalid_hostnames)
    /// TLS no longer compares the SAN, and tells the verifier through
    /// [`PeerCertificates::name_exempt()`].
    pub fn platform_verifier(mut self, verifier: Arc<dyn CertificateVerifier>) -> Self {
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
        config.plan()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::Ed25519PrivateKey;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::vec;

    /// A self-signed Ed25519 leaf for `key`, as a one-element DER chain.
    fn chain_for(key: &Ed25519PrivateKey) -> Vec<Vec<u8>> {
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ed25519(key),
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
        let right = Ed25519PrivateKey::from_bytes([0x11; 32]);
        let wrong = Ed25519PrivateKey::from_bytes([0x22; 32]);
        let chain = chain_for(&right);

        assert!(
            Config::builder()
                .try_identity(chain.clone(), SigningKey::Ed25519(right.clone()))
                .is_ok()
        );
        let err = Config::builder()
            .try_identity(chain.clone(), SigningKey::Ed25519(wrong.clone()))
            .err()
            .expect("mismatched key must be rejected");
        assert!(matches!(err, ConfigError::IdentityKeyMismatch), "{err:?}");

        // Same for the `Identity`-level check and for an empty / garbage chain.
        assert!(
            Identity::new(chain.clone(), SigningKey::Ed25519(right))
                .check_key_matches_leaf()
                .is_ok()
        );
        assert!(matches!(
            Identity::new(chain, SigningKey::Ed25519(wrong.clone())).check_key_matches_leaf(),
            Err(ConfigError::IdentityKeyMismatch)
        ));
        assert!(matches!(
            Identity::new(Vec::new(), SigningKey::Ed25519(wrong.clone())).check_key_matches_leaf(),
            Err(ConfigError::IdentityChainEmpty)
        ));
        assert!(matches!(
            Identity::new(vec![vec![0x30, 0x00]], SigningKey::Ed25519(wrong))
                .check_key_matches_leaf(),
            Err(ConfigError::IdentityLeaf(_))
        ));
        // An external key has nothing to compare and passes.
        assert!(
            Identity::new(
                vec![vec![0x30, 0x00]],
                SigningKey::External {
                    schemes: vec![SignatureScheme(0x0807)]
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
            .add_der(chain_for(&Ed25519PrivateKey::from_bytes([0x55; 32])).remove(0))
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
        let key = Ed25519PrivateKey::from_bytes([0x33; 32]);
        let chain = chain_for(&key);
        let external =
            |schemes| Config::builder().identity(chain.clone(), SigningKey::External { schemes });
        let reason = || ConfigError::ExternalSigningRequiresTls13;
        for max in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            assert_eq!(
                external(vec![SignatureScheme(0x0807)])
                    .max_version(max)
                    .build()
                    .err(),
                Some(reason())
            );
            let plugin = Arc::new(LocalSigner::new(SigningKey::Ed25519(key.clone())));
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
        ] {
            assert_eq!(
                external(schemes)
                    .min_version(ProtocolVersion::TLSv1_3)
                    .build()
                    .err(),
                Some(ConfigError::NoSigningScheme)
            );
        }
        let mut cfg = external(vec![SignatureScheme(0x0807)])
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
        let right = Ed25519PrivateKey::from_bytes([0x33; 32]);
        let wrong = Ed25519PrivateKey::from_bytes([0x44; 32]);
        let chain = chain_for(&right);

        let ok: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(SigningKey::Ed25519(right)));
        assert!(Config::builder().try_private_key(chain.clone(), ok).is_ok());

        let bad: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(SigningKey::Ed25519(wrong)));
        assert!(matches!(
            Config::builder().try_private_key(chain.clone(), bad).err(),
            Some(ConfigError::IdentityKeyMismatch)
        ));

        /// A device-style signer that cannot read its public key back.
        struct Opaque;
        impl HandshakeSigner for Opaque {
            fn schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme(0x0807)]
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
        let first = Ed25519PrivateKey::from_bytes([0x33; 32]);
        let second = Ed25519PrivateKey::from_bytes([0x44; 32]);
        let plugin: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(SigningKey::Ed25519(
            Ed25519PrivateKey::from_bytes([0x33; 32]),
        )));
        let with_plugin = || {
            Config::builder()
                .min_version(ProtocolVersion::TLSv1_3)
                .private_key(chain_for(&first), Arc::clone(&plugin))
                .stapled_ocsp_response(vec![1, 2, 3])
        };
        let external = SigningKey::External {
            schemes: vec![SignatureScheme(0x0807)],
        };
        let by_identity = with_plugin().identity(chain_for(&second), external.clone());
        assert!(by_identity.inner.signer.is_none());
        assert!(by_identity.inner.stapled_ocsp_response.is_none());

        let by_try = with_plugin()
            .try_identity(chain_for(&second), SigningKey::Ed25519(second.clone()))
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
            .identity(chain_for(&second), SigningKey::Ed25519(second));
        assert!(first_install.inner.stapled_ocsp_response.is_some());
    }
}

/// Lifetime of a server-issued ticket, from one second through seven days.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TicketLifetime(core::num::NonZeroU32);
impl TicketLifetime {
    pub fn new(seconds: u32) -> Result<Self, ConfigError> {
        core::num::NonZeroU32::new(seconds)
            .filter(|s| s.get() <= super::limits::TICKET_LIFETIME_MAX)
            .map(Self)
            .ok_or(ConfigError::TicketLifetime)
    }
    pub fn seconds(self) -> u32 {
        self.0.get()
    }
}
impl Default for TicketLifetime {
    fn default() -> Self {
        Self::new(super::limits::TICKET_LIFETIME_DEFAULT).expect("valid default ticket lifetime")
    }
}

/// RFC 8449 protected plaintext limit from 64 through 16,385 bytes.
/// TLS 1.3 includes the inner content type.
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
    for n in [0, 604801, u32::MAX] {
        assert_eq!(TicketLifetime::new(n), Err(ConfigError::TicketLifetime));
    }
    for n in [1, 604800] {
        assert_eq!(TicketLifetime::new(n).unwrap().seconds(), n);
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
        assert_eq!(max.send_cap(version), 16384);
        assert!(max.accepts_inbound(version, max_len));
        assert!(!max.accepts_inbound(version, max_len + 1));
    }
}
