//! The TLS 1.3 client handshake state machine.
//!
//! [`ClientConnection`] drives a full 1-RTT client handshake over the sans-I/O
//! [`ConnectionCore`]: it emits a `ClientHello`, processes the server flight
//! (`ServerHello`, then the encrypted `EncryptedExtensions`, `Certificate`,
//! `CertificateVerify`, `Finished`), authenticates the server, and sends its
//! own `Finished`, after which application data flows under the application
//! traffic keys.

use super::common::{CloseReason, Closed};
use super::common::{Engine13, drive13};
use super::record13::{ConnectionCore, TrafficSecrets};
use crate::ec::x25519::{X25519PrivateKey, X25519PublicKey};
use crate::ec::{BoxedEcdhPrivateKey, CurveId};
use crate::tls::SupportedCipherSuite;

use crate::mlkem::{CIPHERTEXT_BYTES, MlKem768Ciphertext, MlKem768DecapsKey};
use crate::rng::RngCore;
use crate::tls::ReferenceName;
use crate::tls::codec::extension as ext;
use crate::tls::codec::{
    CertificateFormat, CertificateList, CipherSuite, ClientHello, ExtensionType, NamedGroup,
    Random, ReadCursor, ServerHello, SignatureScheme, hs_type, read_handshake,
    validate_new_session_ticket, with_len_u16, with_len_u24,
};
use crate::tls::crypto::{
    KeySchedule, Secret, SuiteParams, certificate_verify_content, default_suites,
    finished_verify_data, kex, lookup_suite, tls_exporter, verify_signature,
};
use crate::tls::{AlertDescription, Error, ProtocolVersion, SigningKey};
#[cfg(test)]
use crate::tls::{RootCertStore, crypto::HashAlg};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::zeroize::Zeroizing;

use crate::tls::limits::MAX_HRR_COOKIE_LEN;

/// Configuration for a TLS client.
///
/// `pub(crate)`: external users build a [`crate::tls::Config`] and call
/// [`crate::tls::Connection::client`], which derives this internal config.
#[derive(Clone)]
pub(crate) struct ClientConfig {
    pub(crate) common: Arc<crate::tls::opts::EngineCommon>,
    /// When `true`, the ClientHello additionally offers TLS 1.2 (the 1.2
    /// ECDHE-AEAD suites, `supported_versions = [1.3, 1.2]`, plus
    /// `ec_point_formats` / `extended_master_secret`) so a 1.2-only server can
    /// negotiate; on a 1.2 ServerHello the engine signals a downgrade rather
    /// than erroring. Set by the version-spanning client front-end; `false`
    /// keeps a pure-1.3 ClientHello (pinned 1.3).
    pub offer_tls12: bool,
    /// Exercise future-version ClientHello values outside local policy.
    #[cfg(test)]
    pub test_wire_record_limit: Option<u16>,
    /// Groups the first ClientHello carries a `key_share` for (a subset of
    /// the offered groups). Empty (the default) means every offered group
    /// when [`Self::groups`] is set, and [`DEFAULT_SHARE_GROUPS`] when it
    /// is not. See [`crate::tls::Config::key_shares`].
    pub key_share_groups: Vec<NamedGroup>,
    /// The key-exchange groups offered in `supported_groups`, in preference
    /// order. Empty (the default) offers every group the engine implements
    /// ([`NamedGroup::TLS13`]). Groups the
    /// engine does not implement are dropped; a list that leaves nothing is
    /// rejected at construction with [`crate::tls::ConfigError::NoUsableGroups`]. See
    /// [`crate::tls::Config::key_exchange_groups`].
    pub groups: Vec<NamedGroup>,
}

impl ClientConfig {
    #[cfg(test)]
    pub fn new(roots: RootCertStore) -> Self {
        Self::from_common(Arc::new(crate::tls::opts::EngineCommon {
            roots,
            ..Default::default()
        }))
    }
    pub(crate) fn from_common(common: Arc<crate::tls::opts::EngineCommon>) -> Self {
        ClientConfig {
            common,
            offer_tls12: false,
            #[cfg(test)]
            test_wire_record_limit: None,
            key_share_groups: Vec::new(),
            groups: Vec::new(),
        }
    }
}

/// RFC 8446 section 4.1.4 pins the suite even on a cookie-only retry.
#[derive(Clone, Copy)]
struct HrrSelection {
    suite: CipherSuite,
    group: Option<NamedGroup>,
}

/// The client handshake progress.
#[derive(PartialEq, Eq)]
enum State {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    /// mTLS external-signing pause: our Certificate has been emitted and we are
    /// waiting for the caller to supply the client `CertificateVerify`
    /// signature, after which the rest of our flight (CertificateVerify +
    /// Finished + key install) runs.
    AwaitingCertVerifySignature,
    Connected,
    Closed(Closed),
}

/// State stashed while the client mTLS flight is suspended awaiting an external
/// `CertificateVerify` signature (see [`SigningKey::External`]). Holds the bytes
/// to sign plus what `finish_client_flight` needs to complete the flight.
struct PendingClientFlight {
    /// Negotiated signature scheme for the client `CertificateVerify`.
    scheme: SignatureScheme,
    /// The signature input the caller signs.
    content: Vec<u8>,
    /// Negotiated cipher suite.
    suite: SuiteParams,
    /// Client / server 1-RTT application secrets, installed once the flight
    /// finishes.
    cats: Secret,
    sats: Secret,
}

/// The groups the first ClientHello carries a `key_share` for when neither
/// the offer ([`ClientConfig::groups`]) nor the shares
/// ([`ClientConfig::key_share_groups`]) are configured.
///
pub(crate) const DEFAULT_SHARE_GROUPS: [NamedGroup; 3] = [
    NamedGroup::TLS13[0],
    NamedGroup::TLS13[1],
    NamedGroup::TLS13[2],
];

/// Resolves [`ClientConfig::groups`] against [`NamedGroup::TLS13`]: an empty
/// restriction offers the defaults; otherwise the restriction's order is
/// kept and groups outside [`NamedGroup::TLS13`] are dropped. Fails closed
/// when nothing is left, so a typo cannot silently widen the offer back to
/// the defaults.
pub(crate) fn select_offered_groups(restriction: &[NamedGroup]) -> Result<Vec<NamedGroup>, Error> {
    if restriction.is_empty() {
        return Ok(NamedGroup::TLS13.to_vec());
    }
    let mut out = Vec::with_capacity(restriction.len());
    for g in restriction {
        if NamedGroup::TLS13.contains(g) && !out.contains(g) {
            out.push(*g);
        }
    }
    if out.is_empty() {
        return Err(crate::tls::ConfigError::NoUsableGroups.into());
    }
    Ok(out)
}

/// The client's ephemeral (EC)DHE private keys, one per curve, drawn up
/// front so a HelloRetryRequest needs no RNG. X25519 and P-256 / P-384 are
/// shared with the hybrid groups that embed them.
struct EcEphemerals {
    x25519: X25519PrivateKey,
    p256: BoxedEcdhPrivateKey,
    p384: BoxedEcdhPrivateKey,
}

/// A TLS 1.3 client connection.
pub struct ClientConnection {
    pub(crate) signing_seed: Option<crate::tls::crypto::sign::SigningSeed>,
    core: ConnectionCore,
    config: ClientConfig,
    server_name: Option<ReferenceName>,
    state: State,
    /// External mTLS signing continuation; `Some` while suspended awaiting the
    /// client `CertificateVerify` signature.
    pending_flight: Option<PendingClientFlight>,

    /// Ephemeral (EC)DHE private keys for the hello's key shares. Dropped
    /// (and zeroized) once the ServerHello's key agreement is done; `None`
    /// from then on.
    ec_eph: Option<EcEphemerals>,
    /// Ephemeral ML-KEM-768 key, shared by the X25519MLKEM768 and
    /// SecP256r1MLKEM768 shares (as `x25519` and `p256` are shared with
    /// the plain groups): RFC 9954 §3.2 lets the same `key_exchange` value
    /// appear under several groups of one ClientHello, and the server
    /// answers only one of them. Derived from `mlkem_seeds` by
    /// [`Self::mlkem768`] when a share first needs it (`None` until then):
    /// a client that offers no hybrid, or whose server never asks for one,
    /// never pays the key generation.
    mlkem: Option<MlKem768DecapsKey>,
    mlkem_seeds: Zeroizing<[u8; 64]>,
    /// The `key_exchange` value of every group a hello has carried a share
    /// for, computed once by [`Self::prepare_key_shares`] and reused by
    /// every build of the hello: CH2 after a HelloRetryRequest repeats
    /// CH1's shares (RFC 8446 §4.1.2) without recomputing the public keys.
    key_shares: Vec<(NamedGroup, Vec<u8>)>,

    /// CH1 state retained for HelloRetryRequest replay (RFC 8446 §4.1.2):
    /// CH2 must reuse the same client_random and offered_groups, narrowed to
    /// the HRR-selected group.
    client_random: Random,
    offered_suites: Vec<CipherSuite>,
    offered_groups: Vec<NamedGroup>,
    /// The groups CH1 actually carried a `key_share` for (a subset of
    /// `offered_groups`). RFC 8446 §4.1.4: a HelloRetryRequest that selects
    /// one of these is a protocol violation - the server already had a
    /// usable share - and the client MUST abort with `illegal_parameter`.
    ch1_share_groups: Vec<NamedGroup>,
    /// The extensions of the last ClientHello sent, which are the ones the
    /// server may answer (RFC 8446 §4.2).
    offered_extensions: Vec<ExtensionType>,
    hrr: Option<HrrSelection>,
    /// The group of the server's `key_share`, once the ServerHello fixed it.
    negotiated_group: Option<NamedGroup>,

    /// What the ServerHello settles, set together: the suite, the key
    /// schedule and both handshake traffic secrets.
    hs: Option<HandshakeKeys>,

    /// `exporter_master_secret` for [`Self::tls_exporter`] (RFC 8446 §7.5).
    exporter_secret: Option<Secret>,

    cert_chain: Option<crate::tls::CertChain>,
    /// The CRL stapled on the leaf at our request, unread. Judged with the
    /// chain in `on_certificate_verify`; `None` when the server didn't
    /// staple.
    peer_stapled_crl: Option<Vec<u8>>,
    /// RFC 6066 §8 + RFC 8446 §4.4.2.1: the OCSP response in the
    /// `status_request` extension of each certificate, by position in
    /// `cert_chain`. Unjudged until `CertificateVerify`.
    peer_ocsp_responses: Vec<Option<Vec<u8>>>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under, for the negotiated-parameter report. `None` until
    /// then.
    peer_signature_scheme: Option<SignatureScheme>,

    /// The ALPN protocol the server picked from our advertised list, if any.
    /// Populated from the server's `EncryptedExtensions`.
    alpn_negotiated: Option<Vec<u8>>,

    /// mTLS: set when the server sent a `CertificateRequest` between EE and
    /// its `Certificate`. Drives client-cert emission after server Finished.
    cert_request_received: bool,
    /// The `signature_algorithms` the server's `CertificateRequest` offered
    /// (RFC 8446 §4.3.2). Our `CertificateVerify` MUST use one of them
    /// (§4.4.3); a configured client key that cannot is not presented.
    cr_signature_algorithms: Vec<SignatureScheme>,

    /// When `true`, our ClientHello offered TLS 1.2 alongside 1.3, so a 1.2
    /// ServerHello triggers a downgrade (see `downgrade_to_tls12`) rather than
    /// `UnsupportedVersion`.
    offer_tls12: bool,
    /// Set in `on_server_hello` when the server selected TLS 1.2 and we had
    /// offered it: the version-spanning client front-end then hands the
    /// already-sent ClientHello to a TLS 1.2 engine. No alert is emitted and no
    /// state advances.
    downgrade_to_tls12: bool,
    /// The exact ClientHello handshake-message bytes we emitted (header
    /// included), retained so a 1.2 downgrade can seed the TLS 1.2 engine's
    /// transcript with them without re-encoding.
    sent_client_hello: Vec<u8>,
}

// Engine-level accessors; `Connection` answers these for callers itself.
#[expect(
    dead_code,
    reason = "engine accessors the public Connection answers on its own"
)]
impl ClientConnection {
    /// The negotiated cipher suite's wire identifier (e.g. `0x1301` for
    /// `TLS_AES_128_GCM_SHA256`), available once the `ServerHello` has been
    /// processed.
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.suite().map(|s| s.id)
    }

    /// The negotiated protocol version string (always `"TLSv1.3"` here),
    /// available once the `ServerHello` has been processed.
    pub fn protocol_version(&self) -> Option<&'static str> {
        self.suite().map(|_| "TLSv1.3")
    }

    /// The peer's certificate chain in wire order (DER), leaf first. Empty until
    /// the server's `Certificate` message has been received.
    pub fn peer_certificates(&self) -> Option<&crate::tls::CertChain> {
        self.cert_chain.as_ref()
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature, - its `CertificateVerify` - once verified.
    pub fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.peer_signature_scheme
    }

    /// DER bytes of the OCSP response the peer stapled on each certificate
    /// (RFC 6066 §8 + RFC 8446 §4.4.2.1). Unjudged until `CertificateVerify`.
    pub fn peer_ocsp_responses(&self) -> &[Option<Vec<u8>>] {
        &self.peer_ocsp_responses
    }

    /// DER bytes of the CRL stapled on the leaf at our request, unjudged
    /// until `CertificateVerify`. `None` when the server did not staple.
    pub fn peer_stapled_crl(&self) -> Option<&[u8]> {
        self.peer_stapled_crl.as_deref()
    }

    /// The key-exchange group of the server's `key_share`, once the
    /// ServerHello has been processed.
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.negotiated_group
    }

    /// `true` once a HelloRetryRequest has been processed (RFC 8446 §4.1.4).
    pub fn hello_retry_request_seen(&self) -> bool {
        self.hrr.is_some()
    }

    /// Number of post-handshake `KeyUpdate` messages received from the server.
    pub fn peer_key_updates(&self) -> u32 {
        self.core.traffic().map_or(0, TrafficSecrets::received)
    }

    /// Number of `KeyUpdate` messages this client has sent (explicit
    /// [`request_key_update`](Self::request_key_update) calls and the
    /// automatic pre-limit rekeys alike).
    pub fn sent_key_updates(&self) -> u32 {
        self.core.traffic().map_or(0, TrafficSecrets::sent)
    }

    /// RFC 8449: `true` when the server echoed `record_size_limit`, so both
    /// sides are bound to the negotiated limits.
    pub fn record_size_limit_negotiated(&self) -> bool {
        self.core.record_size_limits().1.is_some()
    }

    /// The ALPN protocol the server selected, if any (e.g. `b"h2"`).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_negotiated.as_deref()
    }

    /// The client random sent in the ClientHello. Exposed for keylogfile
    /// output (NSS SSLKEYLOGFILE format keys each line by client random).
    pub fn client_random(&self) -> [u8; 32] {
        self.client_random
    }

    /// The negotiated client_handshake_traffic_secret, available after
    /// `ServerHello` is processed. Intended for keylogfile output.
    pub fn client_handshake_traffic_secret(&self) -> Option<Vec<u8>> {
        self.hs
            .as_ref()
            .map(|h| h.client_secret.as_slice().to_vec())
    }

    /// The negotiated server_handshake_traffic_secret. See
    /// `client_handshake_traffic_secret`.
    pub fn server_handshake_traffic_secret(&self) -> Option<Vec<u8>> {
        self.hs
            .as_ref()
            .map(|h| h.server_secret.as_slice().to_vec())
    }

    /// `client_application_traffic_secret_0`, available after the handshake
    /// completes.
    pub fn client_application_traffic_secret_0(&self) -> Option<Vec<u8>> {
        self.core
            .traffic()
            .map(|t| t.write_secret().as_slice().to_vec())
    }

    /// `server_application_traffic_secret_0`, available after the handshake
    /// completes.
    pub fn server_application_traffic_secret_0(&self) -> Option<Vec<u8>> {
        self.core
            .traffic()
            .map(|t| t.read_secret().as_slice().to_vec())
    }

    /// `exporter_master_secret`, available after the handshake completes.
    pub fn exporter_master_secret(&self) -> Option<Vec<u8>> {
        self.exporter_secret.as_ref().map(|s| s.as_slice().to_vec())
    }

    /// TLS 1.3 application-layer Exporter (RFC 8446 §7.5 / RFC 5705).
    /// Derives `out.len()` bytes from the `exporter_master_secret` under
    /// `(label, context)`. Returns `Err(InappropriateState)` before the
    /// handshake completes.
    pub fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        // The exporter secret is derived before the peer's Finished (and,
        // on the server, the client's Certificate/CertificateVerify) has
        // been verified; exporting then would hand out keying material
        // bound to a handshake that may still fail.
        if !self.is_handshake_complete() {
            return Err(Error::InappropriateState);
        }
        let ems = self
            .exporter_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let suite = self.suite().ok_or(Error::InappropriateState)?;
        tls_exporter(suite.hash, ems, label, context, out)
    }
}

/// What a TLS 1.3 ServerHello settles, kept together so the suite never
/// exists without the key schedule and handshake secrets derived under it.
pub(super) struct HandshakeKeys {
    pub(super) suite: SuiteParams,
    pub(super) ks: KeySchedule,
    pub(super) client_secret: Secret,
    pub(super) server_secret: Secret,
}

impl ClientConnection {
    /// The negotiated suite, once the ServerHello is in.
    fn suite(&self) -> Option<SuiteParams> {
        self.hs.as_ref().map(|h| h.suite)
    }
}

impl ClientConnection {
    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// `rng` supplies the ephemeral key shares and the client random. Offers all
    /// supported cipher suites and both key-exchange groups.
    ///
    /// Errors with [`ConfigError::NoUsableCipherSuites`](crate::tls::ConfigError::NoUsableCipherSuites) when a non-empty
    /// [`ClientConfig::cipher_suites`] restriction excludes every TLS 1.3
    /// suite - failing closed at construction instead of silently widening
    /// the offer back to the defaults.
    pub fn new<R: RngCore + crate::rng::CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        // TLS 1.3 suites first; each version in this CPU's default order.
        let mut available = default_suites(ProtocolVersion::TLSv1_3);
        if config.offer_tls12 {
            available.extend(default_suites(ProtocolVersion::TLSv1_2));
        }
        let available: Vec<_> = available.iter().map(|p| p.suite).collect();
        let suites = super::select_offered_suites(&config.common.cipher_suites, &available)?;
        let groups = select_offered_groups(&config.groups)?;
        Self::new_with_offer_inner(config, server_name, rng, &suites, &groups, &[])
    }

    #[cfg(test)]
    pub(crate) fn new_with_offer<R: RngCore + crate::rng::CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Self {
        Self::new_with_offer_inner(config, server_name, rng, suites, groups, &[])
            .expect("ClientConnection::new_with_offer: could not build ClientHello")
    }

    /// Like [`new_with_offer`] but only includes `key_share` entries for the
    /// groups listed in `share_groups` (a subset of `groups`). Lets a test
    /// drive a deployment where the client advertises more groups in
    /// `supported_groups` than it ships shares for - the configuration HRR
    /// exists to fix. Empty `share_groups` is equivalent to
    /// [`new_with_offer`] (share for every offered group, or the default
    /// shares for the default offer).
    #[cfg(test)]
    pub(crate) fn new_with_offer_partial_shares<R: RngCore + crate::rng::CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_groups: &[NamedGroup],
    ) -> Self {
        Self::new_with_offer_inner(config, server_name, rng, suites, groups, share_groups)
            .expect("ClientConnection::new_with_offer_partial_shares: could not build ClientHello")
    }

    fn new_with_offer_inner<R: RngCore + crate::rng::CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_groups: &[NamedGroup],
    ) -> Result<Self, Error> {
        // An explicit `share_groups` (test drivers) wins; otherwise the
        // configured `key_share_groups`, then the default shares.
        let configured_shares = config.key_share_groups.clone();
        let share_groups = if !share_groups.is_empty() {
            share_groups
        } else if !configured_shares.is_empty() {
            configured_shares.as_slice()
        } else if config.groups.is_empty() && groups == NamedGroup::TLS13 {
            // The default offer: shares for the usual groups only (see
            // `DEFAULT_SHARE_GROUPS`). An explicit offer gets a share for
            // every group in it - the caller chose them.
            &DEFAULT_SHARE_GROUPS[..]
        } else {
            &[][..]
        };
        let x25519 = X25519PrivateKey::try_generate(rng).map_err(Error::Entropy)?;
        let p256 = BoxedEcdhPrivateKey::try_generate(CurveId::P256, rng).map_err(Error::Entropy)?;
        let p384 = BoxedEcdhPrivateKey::try_generate(CurveId::P384, rng).map_err(Error::Entropy)?;
        let mut mlkem_seeds = Zeroizing::new([0u8; 64]);
        rng.try_fill_bytes(&mut mlkem_seeds[..])
            .map_err(Error::Entropy)?;
        // Whether this ClientHello also offers TLS 1.2 (set by the
        // version-spanning client front-end via `ClientConfig::offer_tls12`).
        // Captured before `config` is moved into the struct below.
        let offer_tls12 = config.offer_tls12;
        let mut random: Random = [0u8; 32];
        rng.try_fill_bytes(&mut random).map_err(Error::Entropy)?;
        let mut conn = ClientConnection {
            core: ConnectionCore::new_client(),
            signing_seed: crate::tls::crypto::sign::SigningSeed::reserve(
                config.common.identity.as_deref(),
                rng,
            )?,
            config,
            server_name,
            state: State::WaitServerHello,
            pending_flight: None,
            ec_eph: Some(EcEphemerals { x25519, p256, p384 }),
            mlkem: None,
            mlkem_seeds,
            key_shares: Vec::new(),
            client_random: random,
            offered_suites: suites.to_vec(),
            offered_groups: groups.to_vec(),
            ch1_share_groups: groups
                .iter()
                .copied()
                .filter(|g| share_groups.is_empty() || share_groups.contains(g))
                .filter(|g| NamedGroup::TLS13.contains(g))
                .collect(),
            offered_extensions: Vec::new(),
            hrr: None,
            negotiated_group: None,

            hs: None,
            exporter_secret: None,
            cert_chain: None,
            peer_stapled_crl: None,
            peer_ocsp_responses: Vec::new(),
            peer_signature_scheme: None,
            alpn_negotiated: None,
            cert_request_received: false,
            cr_signature_algorithms: Vec::new(),
            offer_tls12,
            downgrade_to_tls12: false,
            sent_client_hello: Vec::new(),
        };
        conn.prepare_key_shares(groups, share_groups);
        let (hello, offered) =
            conn.build_client_hello(random, suites, groups, share_groups, &[])?;
        conn.offered_extensions = offered;
        // Retain the exact emitted ClientHello bytes so a TLS 1.2 downgrade can
        // seed the 1.2 engine's transcript with them (the 1.2 server hashed
        // these same bytes).
        conn.sent_client_hello = hello.clone();
        conn.core.emit_handshake(&hello);
        Ok(conn)
    }

    /// Builds a ClientHello. If `share_only` is non-empty, only those groups
    /// get a `key_share` entry (used for HRR retry, where the server picked a
    /// specific group); if empty, all `groups` get one. `extra_extensions`
    /// (typically the HRR-supplied `cookie`) are appended verbatim.
    ///
    /// With the bytes come the types of the extensions they carry.
    fn build_client_hello(
        &self,
        random: Random,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_only: &[NamedGroup],
        extra_extensions: &[crate::tls::codec::RawExtension],
    ) -> Result<(Vec<u8>, Vec<ExtensionType>), Error> {
        let offer_tls12 = self.offer_tls12;
        // The caller prepares key shares before building the hello.
        let mut key_shares = Vec::new();
        for &g in groups {
            if !share_only.is_empty() && !share_only.contains(&g) {
                continue;
            }
            match self.key_shares.iter().find(|(k, _)| *k == g) {
                Some((_, share)) => key_shares.push((g, share.clone())),
                None => {
                    debug_assert!(false, "key share for {g:?} not prepared");
                    return Err(Error::InappropriateState);
                }
            }
        }
        let mut extensions = alloc::vec![
            ext::supported_groups_list(groups),
            ext::signature_algorithms_list(&ext::handshake_schemes(
                &self.config.common.signature_policy,
                offer_tls12
            )),
            ext::certificate_schemes(&self.config.common.signature_policy),
            if offer_tls12 {
                // Offer both 1.3 and 1.2 so a 1.2-only server can negotiate.
                ext::client_supported_versions_with_tls12()
            } else {
                ext::client_supported_versions()
            },
            ext::client_key_shares(&key_shares),
        ];
        // TLS 1.2 ECDHE peers expect `ec_point_formats` (uncompressed),
        // negotiate Extended Master Secret (RFC 7627), and require secure
        // renegotiation signalling (RFC 5746 - a 1.2 server echoes
        // `renegotiation_info` only if we offered it, and our 1.2 engine
        // rejects a ServerHello missing the echo). The pure-1.3 CH omits all
        // three; a 1.3 server ignores them.
        if offer_tls12 {
            extensions.push(ext::ec_point_formats());
            extensions.push(ext::extended_master_secret_empty());
            extensions.push(ext::renegotiation_info_empty());
        }
        // RFC 6066 §3: SNI carries a host name only. Omit it when there is no
        // server name or the name is an IP literal (still verified against
        // the certificate's iPAddress SAN entries).
        if let Some(host) = super::common::sni_host_name(self.server_name.as_ref()) {
            extensions.insert(0, ext::try_server_name(host)?);
        }
        if !self.config.common.alpn_protocols.is_empty() {
            let protos: alloc::vec::Vec<&[u8]> = self
                .config
                .common
                .alpn_protocols
                .iter()
                .map(alloc::vec::Vec::as_slice)
                .collect();
            extensions.push(ext::try_alpn_protocols(&protos)?);
        }
        if let Some(limit) = self.config.common.record_size_limit {
            let bytes = limit.bytes();
            #[cfg(test)]
            let bytes = self.config.test_wire_record_limit.unwrap_or(bytes);
            extensions.push(ext::record_size_limit(bytes));
        }
        // RFC 6066 §8: opt into OCSP stapling. We advertise unconditionally;
        // the server stapes only if it has a response provisioned, and on
        // TLS 1.3 the staple rides in the leaf `CertificateEntry`'s per-cert
        // `status_request` extension (RFC 8446 §4.4.2.1).
        extensions.push(ext::status_request_ocsp());
        // Not a registered extension, so only sent when asked for.
        if self.config.common.request_stapled_crl {
            extensions.push(ext::stapled_crl_request());
        }
        extensions.extend_from_slice(extra_extensions);
        let offered = extensions.iter().map(|(ty, _)| *ty).collect();
        // `try_encode` rather than `encode`: the extension list can carry the
        // `cookie` of a HelloRetryRequest, echoed verbatim, so an overlong
        // hello must surface as an error instead of tripping the encoder's
        // length assertion.
        let bytes = ClientHello {
            // RFC 8446 §4.1.2: TLS 1.3 keeps `legacy_version = 0x0303` and
            // signals the real version via `supported_versions`.
            legacy_version: 0x0303,
            random,
            // Empty: nothing resumes, and the rest of the middlebox
            // compatibility mode (RFC 8446 §D.4) is not offered.
            session_id: Vec::new(),
            cipher_suites: suites.to_vec(),
            extensions,
        }
        .try_encode()?;

        Ok((bytes, offered))
    }

    /// Feeds received TLS bytes.
    pub fn read_tls(&mut self, bytes: &[u8]) {
        self.core.read_tls(bytes);
    }

    /// Removes and returns bytes queued for transmission.
    #[cfg(test)]
    pub fn write_tls(&mut self) -> Vec<u8> {
        self.core.write_tls()
    }

    /// [`write_tls`](Self::write_tls) appending to `out`; returns the count.
    /// Into an empty `out` the buffers trade places, so nothing allocates.
    pub fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.core.write_tls_into(out)
    }

    /// Whether there are bytes queued for transmission.
    pub fn wants_write(&self) -> bool {
        self.core.wants_write()
    }

    /// Bytes queued for transmission and not yet drained.
    pub(crate) fn pending_output(&self) -> usize {
        self.core.pending_output()
    }

    /// Whether the handshake is still in progress.
    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected | State::Closed(_))
    }

    /// True once the handshake has actually completed (peer authenticated).
    /// Unlike `!is_handshaking()`, this stays `false` when the connection was
    /// closed - by an error or a peer alert - before completion.
    pub fn is_handshake_complete(&self) -> bool {
        matches!(
            self.state,
            State::Connected
                | State::Closed(Closed {
                    completed: true,
                    ..
                })
        )
    }

    /// True once a ServerHello selecting TLS 1.2 has flagged a downgrade (only
    /// possible when this client offered 1.2). The version-spanning front-end
    /// then hands [`sent_client_hello`](Self::sent_client_hello) to a TLS 1.2
    /// engine. No alert is emitted and no state advances when this is set.
    pub(crate) fn downgrade_requested(&self) -> bool {
        self.downgrade_to_tls12
    }

    /// The exact ClientHello handshake-message bytes this engine emitted -
    /// used to seed a TLS 1.2 engine's transcript on downgrade.
    pub(crate) fn sent_client_hello(&self) -> &[u8] {
        &self.sent_client_hello
    }

    /// True once the peer's close_notify alert has been processed.
    ///
    /// After transport EOF, a `false` here means the TLS stream was cut
    /// without a graceful shutdown - for EOF-delimited application
    /// protocols that is a truncation attack indicator (RFC 8446 §6.1).
    pub fn received_close_notify(&self) -> bool {
        self.core.received_close_notify()
    }

    /// Sends application data (only valid once the handshake completes, and
    /// only until [`Self::send_close_notify`]: RFC 8446 §6.1 forbids sending
    /// anything after our own `close_notify`. Both misuses are reported as
    /// `InappropriateState`; the read side is unaffected).
    ///
    /// Returns `Err(TooManyRecords)` if the write side hit the per-key
    /// record-sequence cap and the record could not be protected - the bytes
    /// were NOT transmitted. The automatic `KeyUpdate` normally rekeys long
    /// before that point (see `ConnectionCore::send_application_data`).
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        self.core.send_application_data(data)
    }

    /// Test hook: emits one protected `application_data` record carrying all
    /// of `data`, bypassing the peer-limit fragmentation of
    /// `send_application_data`, to exercise the peer's RFC 8449 receive-side
    /// enforcement.
    #[cfg(test)]
    pub(crate) fn emit_unfragmented_application_data_for_test(&mut self, data: &[u8]) {
        self.core.emit_unfragmented_application_data_for_test(data);
    }

    /// Test hook: feed one complete handshake message straight into the
    /// state machine, bypassing the record layer. Used to exercise
    /// post-handshake rules a well-behaved peer's record stream cannot reach.
    #[cfg(test)]
    pub(crate) fn handle_handshake_for_test(&mut self, msg: &[u8]) -> Result<(), Error> {
        self.dispatch_handshake(msg)
    }

    /// Test hook: bytes still buffered in the handshake transcript. Zero once
    /// the transcript has been sealed at the `Connected` transition.
    #[cfg(test)]
    pub(crate) fn transcript_len_for_test(&self) -> usize {
        self.core.transcript.buffered_len()
    }

    /// Removes and returns any received application plaintext.
    #[cfg(test)]
    pub fn take_received_plaintext(&mut self) -> Vec<u8> {
        self.core.take_received()
    }

    /// [`take_received_plaintext`](Self::take_received_plaintext) appending
    /// to `out`; returns the count. Into an empty `out` the buffers trade
    /// places, so nothing allocates.
    pub fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.core.take_received_into(out)
    }

    /// Queues a `close_notify`.
    pub fn send_close_notify(&mut self) {
        self.core.send_close_notify();
        if self.core.received_close_notify() {
            self.close(CloseReason::Graceful);
        }
    }

    /// Queues a fatal alert with `description` and closes the connection
    /// (see [`crate::tls::Connection::abort_with_alert`]).
    pub(crate) fn abort(&mut self, description: AlertDescription) {
        self.core.send_alert(description);
        self.close(CloseReason::Failed);
    }

    /// Processes all buffered records, advancing the handshake. On a protocol
    /// error it queues a fatal alert and returns the error.
    pub fn process_new_packets(&mut self) -> Result<(), Error> {
        drive13(self)
    }

    /// Parks the engine in [`State::Closed`] for good. A suspended mTLS
    /// flight (`pending_flight`, holding the 1-RTT application secrets) is
    /// dropped with it: left in place, a later
    /// [`provide_signature`](Self::provide_signature) would emit
    /// CertificateVerify + Finished, install the application keys and mark
    /// the handshake complete on a connection that had already failed.
    fn close(&mut self, reason: CloseReason) {
        if !matches!(self.state, State::Closed(_)) {
            self.state = State::Closed(Closed {
                reason,
                completed: self.is_handshake_complete(),
            });
        }
        self.pending_flight = None;
    }

    fn dispatch_handshake(&mut self, msg: &[u8]) -> Result<(), Error> {
        let mut c = ReadCursor::new(msg);
        let (msg_type, body) = read_handshake(&mut c)?;

        match self.state {
            State::WaitServerHello => self.on_server_hello(msg_type, body, msg),
            State::WaitEncryptedExtensions => self.on_encrypted_extensions(msg_type, msg),
            State::WaitCertificate => self.on_certificate(msg_type, body, msg),
            State::WaitCertificateVerify => self.on_certificate_verify(msg_type, body, msg),
            State::WaitFinished => self.on_finished(msg_type, body, msg),
            // Suspended mid-flight awaiting our own external signature; the peer
            // must not be sending anything yet.
            State::AwaitingCertVerifySignature => Err(Error::UnexpectedMessage),
            State::Connected => self.on_post_handshake(msg_type, body),
            State::Closed(_) => Err(Error::UnexpectedMessage),
        }
    }

    /// Handles post-handshake messages (RFC 8446 §4.6).
    ///
    /// * `NewSessionTicket` (type 4) is checked and dropped. This client asks
    ///   for none, but some servers send them all the same, and nothing here
    ///   resumes a session.
    /// * `KeyUpdate` (type 24) rolls the read key forward and, if requested,
    ///   the write key plus an outgoing reply (`update_not_requested`).
    /// * Anything else fails with `unexpected_message`.
    fn on_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        match msg_type {
            hs_type::NEW_SESSION_TICKET => {
                self.core.io.budget.control()?;
                validate_new_session_ticket(body)
            }
            hs_type::KEY_UPDATE => self.core.receive_key_update(body),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Requests a key update from the peer. The write side rolls forward
    /// immediately; the read side rolls forward when the peer replies with
    /// its own `KeyUpdate(not_requested)`.
    ///
    /// Returns `Err(InappropriateState)` if called before the handshake
    /// completes.
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        self.core.request_key_update()
    }

    fn on_server_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_HELLO {
            return Err(Error::UnexpectedMessage);
        }
        let (sh, legacy_selected) = (ServerHello::decode(body)?, false);
        if is_hello_retry_request(&sh.random) {
            self.core.require_handshake_boundary()?;
            // RFC 8446 §4.1.4: a HelloRetryRequest carries 0x0303.
            if legacy_selected {
                return Err(Error::Decode);
            }
            return self.on_hello_retry_request(&sh, raw);
        }

        // RFC 8446 §4.1.3: a ServerHello carrying the downgrade sentinel
        // "DOWNGRD\x01" (TLS 1.2) or "...\x00" (TLS 1.1/below) in the last 8
        // bytes of `server_random` is a TLS-1.3-capable server signalling it
        // negotiated a lower version. We offered TLS 1.3 (and, when
        // `offer_tls12`, 1.2 as well); a 1.3-capable server that reached our
        // unmodified offer would have selected 1.3, so the sentinel means our
        // 1.3 offer was stripped on the wire - a downgrade attack. Abort with
        // `illegal_parameter`. (This precedes the version branch below so the
        // attack is caught whether or not we were willing to speak 1.2.)
        let tail: &[u8] = &sh.random[24..];
        if tail == super::client12::DOWNGRADE_SENTINEL_TLS12
            || tail == super::client12::DOWNGRADE_SENTINEL_TLS11_OR_BELOW
        {
            return Err(Error::IllegalParameter);
        }

        // Version branch (RFC 8446 §4.2.1): a TLS 1.3 ServerHello carries
        // `supported_versions = 1.3`; its absence (or a 1.2 value) means the
        // server selected TLS 1.2. If we offered 1.2 (`offer_tls12`) and the
        // sentinel was absent (checked above), this is a genuine 1.2-only
        // server - flag a downgrade and return WITHOUT touching the transcript
        // or emitting anything, so the version-spanning front-end can hand our
        // already-sent ClientHello to a TLS 1.2 engine. Without `offer_tls12`
        // (pinned 1.3) a non-1.3 selection is unacceptable.
        let selected_tls13 = match ext::find(
            &sh.extensions,
            crate::tls::codec::ExtensionType::SUPPORTED_VERSIONS,
        ) {
            Some(sv) => ext::parse_selected_version(sv)? == ProtocolVersion::TLSv1_3,
            None => false,
        };
        // A pre-1.2 `server_version` next to `supported_versions = 1.3` is
        // contradictory (RFC 8446 §4.1.3 fixes 0x0303 for TLS 1.3).
        if legacy_selected && selected_tls13 {
            return Err(Error::IllegalParameter);
        }
        if !selected_tls13 {
            // RFC 8446 §4.1.4: the server "MUST NOT change" its selected
            // version between the HelloRetryRequest and the ServerHello -
            // the HRR's `supported_versions` already committed it to TLS
            // 1.3, so a TLS 1.2 ServerHello after it is a downgrade, not a
            // legitimate 1.2 selection. Refuse it here rather than letting
            // the version-spanning front-end hand the connection to the
            // 1.2 engine.
            if self.hrr.is_some() {
                return Err(Error::IllegalParameter);
            }
            if self.offer_tls12 {
                self.downgrade_to_tls12 = true;
                return Ok(());
            }
            return Err(Error::UnsupportedVersion);
        }

        self.check_responses(&sh.extensions, ext::ServerMessage::ServerHello)?;

        // RFC 8446 §4.1.3: the ServerHello MUST echo `legacy_session_id` from
        // the ClientHello verbatim. This client offers an empty one; any other
        // echo means the server did not faithfully reflect what we offered -
        // abort with illegal_parameter (also applied on the HRR path below).
        if !sh.session_id.is_empty() {
            return Err(Error::IllegalParameter);
        }

        // RFC 8446 §4.1.3: the server MUST select a cipher_suite the client
        // offered in this ClientHello. Reject any other suite with
        // illegal_parameter (mirrors the HRR path's offered-suite check).
        if !self.offered_suites.contains(&sh.cipher_suite) {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.1.4: a ServerHello following a HelloRetryRequest MUST
        // carry the same cipher_suite the HRR selected - the HRR pinned the
        // transcript hash to that suite, so a switch here is a protocol
        // violation even if the new suite was offered.
        if let Some(hrr_suite) = self.hrr.map(|h| h.suite)
            && sh.cipher_suite != hrr_suite
        {
            return Err(Error::IllegalParameter);
        }
        let suite = lookup_suite(sh.cipher_suite).ok_or(Error::HandshakeFailure)?;
        // Confirm TLS 1.3 was selected.
        let sv = ext::find(
            &sh.extensions,
            crate::tls::codec::ExtensionType::SUPPORTED_VERSIONS,
        )
        .ok_or(Error::UnsupportedVersion)?;
        if ext::parse_selected_version(sv)? != ProtocolVersion::TLSv1_3 {
            return Err(Error::UnsupportedVersion);
        }

        // Switch the transcript to the negotiated hash.
        self.core.transcript.set_alg(suite.hash);

        // The server's key share is the only key exchange there is: without
        // one, RFC 8446 §9.2 calls for `missing_extension`.
        let retry_group = self.hrr.and_then(|h| h.group);
        let ks_ext =
            ext::find(&sh.extensions, ExtensionType::KEY_SHARE).ok_or(Error::MissingExtension)?;
        let (group, server_pub) = ext::parse_server_key_share(ks_ext)?;
        // RFC 8446 §4.1.3: the server's key_share group MUST be one the client
        // offered (and for which we therefore hold a private key). Reject any
        // other group with illegal_parameter (mirrors the HRR path's check).
        if !self.offered_groups.contains(&group) {
            return Err(Error::IllegalParameter);
        }
        match retry_group {
            Some(hrr_group) => {
                if group != hrr_group {
                    return Err(Error::IllegalParameter);
                }
            }
            // RFC 8446 §4.2.8: without a HelloRetryRequest "the server selects
            // one of the KeyShareEntry values the client offered" - a group
            // merely listed in `supported_groups` without a share is not one
            // of them. A server wanting such a group must ask for it through
            // an HRR; answering with it directly is `illegal_parameter`. The
            // same holds after a cookie-only HRR, since CH2 repeats CH1's
            // shares unchanged (§4.1.2).
            None => {
                if !self.ch1_share_groups.contains(&group) {
                    return Err(Error::IllegalParameter);
                }
            }
        }
        let shared = self.key_agreement(group, &server_pub)?;
        self.negotiated_group = Some(group);
        // The key exchange is complete: drop
        // every ephemeral key-exchange secret - the (EC)DHE and ML-KEM
        // private keys (zeroized on drop) and the seeds
        // they were derived from. No later message needs them, and keeping
        // them for the connection's lifetime only widens the window in
        // which a memory disclosure could recover the handshake secret.
        self.ec_eph = None;
        self.mlkem = None;
        crate::Zeroize::zeroize(&mut self.mlkem_seeds[..]);

        let mut ks = KeySchedule::new(suite.hash);
        ks.enter_handshake(shared.as_slice());

        self.core.transcript.update(raw);
        let th = self.core.transcript.current_hash();
        let chts = ks.client_handshake_traffic_secret(th.as_slice());
        let shts = ks.server_handshake_traffic_secret(th.as_slice());

        if let Some(kl) = self.config.common.key_log.as_ref() {
            kl.log(
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                &self.client_random,
                chts.as_slice(),
            );
            kl.log(
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                &self.client_random,
                shts.as_slice(),
            );
        }

        self.core
            .install_handshake_read(suite.crypter(&shts), None)?;
        self.core.set_write(suite.crypter(&chts));
        self.core.emit_ccs(); // middlebox compatibility

        self.hs = Some(HandshakeKeys {
            suite,
            ks,
            client_secret: chts,
            server_secret: shts,
        });
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    /// Whether every one of these extensions answers our last hello and has a
    /// place in `message`.
    fn check_responses(
        &self,
        extensions: &[crate::tls::codec::RawExtension],
        message: ext::ServerMessage,
    ) -> Result<(), Error> {
        extensions
            .iter()
            .try_for_each(|(ty, _)| ext::check_response(*ty, &self.offered_extensions, message))
    }

    /// Handles a HelloRetryRequest (RFC 8446 §4.1.4): rewrites the transcript
    /// with the synthetic `message_hash`, validates the selected group is one
    /// we offered, and re-emits ClientHello2 narrowed to that group (echoing
    /// any cookie). Stays in `WaitServerHello` for the real ServerHello.
    fn on_hello_retry_request(&mut self, hrr: &ServerHello, raw: &[u8]) -> Result<(), Error> {
        // Only one HRR per handshake (RFC §4.1.4: the client MUST abort with
        // unexpected_message if a second one arrives).
        if self.hrr.is_some() {
            return Err(Error::UnexpectedMessage);
        }

        self.check_responses(&hrr.extensions, ext::ServerMessage::HelloRetryRequest)?;

        // RFC 8446 §4.1.4: like the real ServerHello, the HRR MUST echo
        // `legacy_session_id` from the ClientHello verbatim; anything else
        // means the server did not faithfully reflect what we offered -
        // abort with illegal_parameter (mirrors the §4.1.3 check on the
        // real-ServerHello path).
        if !hrr.session_id.is_empty() {
            return Err(Error::IllegalParameter);
        }

        // The HRR's cipher_suite must be one we offered.
        if !self.offered_suites.contains(&hrr.cipher_suite) {
            return Err(Error::IllegalParameter);
        }
        let suite = lookup_suite(hrr.cipher_suite).ok_or(Error::HandshakeFailure)?;

        // Validate selected version is TLS 1.3.
        let sv = ext::find(
            &hrr.extensions,
            crate::tls::codec::ExtensionType::SUPPORTED_VERSIONS,
        )
        .ok_or(Error::UnsupportedVersion)?;
        if ext::parse_selected_version(sv)? != ProtocolVersion::TLSv1_3 {
            return Err(Error::UnsupportedVersion);
        }

        // The HRR carries either a `key_share(selected_group)` or a `cookie`
        // (or both). The selected group, if present, must be in our offer.
        let selected_group =
            match ext::find(&hrr.extensions, crate::tls::codec::ExtensionType::KEY_SHARE) {
                Some(body) => {
                    let g = ext::parse_hrr_key_share(body)?;
                    if !self.offered_groups.contains(&g) {
                        return Err(Error::IllegalParameter);
                    }
                    // RFC 8446 §4.1.4: the selected group MUST NOT be one
                    // CH1 already supplied a key_share for.
                    if self.ch1_share_groups.contains(&g) {
                        return Err(Error::IllegalParameter);
                    }
                    Some(g)
                }
                None => None,
            };
        // If neither a new group nor a cookie is present, the HRR makes no
        // change and per RFC §4.1.4 the client MUST abort with
        // illegal_parameter (otherwise we'd loop).
        let cookie_ext = hrr
            .extensions
            .iter()
            .find(|(t, _)| *t == ExtensionType::COOKIE)
            .cloned();
        // RFC 8446 §4.2.2: the cookie is echoed verbatim in CH2. Bound it
        // (see `MAX_HRR_COOKIE_LEN`) so a pre-auth peer cannot hand us a
        // cookie no ClientHello could carry.
        if let Some((_, body)) = cookie_ext.as_ref() {
            if body.len() > MAX_HRR_COOKIE_LEN {
                return Err(Error::IllegalParameter);
            }
            let mut c = ReadCursor::new(body);
            if c.vec_u16()?.is_empty() {
                return Err(Error::Decode);
            }
            c.expect_empty()?;
        }
        if selected_group.is_none() && cookie_ext.is_none() {
            return Err(Error::IllegalParameter);
        }

        // Pin the negotiated hash so the transcript helpers below can
        // run (HRR is the first message after CH1 where we know it).
        self.core.transcript.set_alg(suite.hash);
        // RFC 8446 §4.4.1: replace ClientHello1 with its synthetic message_hash.
        self.core.transcript.replace_with_message_hash();
        self.core.transcript.update(raw);

        // Build CH2: same client_random, same offered_suites/groups, narrow
        // the key_share list to the selected group, echo the cookie verbatim.
        // RFC 8446 §4.1.2: the only `key_share` change CH2 may make is
        // replacing the list with a single share for the HRR-selected group.
        // A cookie-only HRR (no `key_share`) therefore repeats CH1's shares
        // exactly - an empty `share_only` would make `build_client_hello`
        // emit a share for every offered group instead, which the server's
        // CH1/CH2 comparison must refuse.
        let share_only: alloc::vec::Vec<NamedGroup> = match selected_group {
            Some(g) => alloc::vec![g],
            None => self.ch1_share_groups.clone(),
        };
        // A share for the HRR-selected group, when CH1 carried none (the
        // key material was drawn at construction, so no RNG is needed).
        let offered_groups = self.offered_groups.clone();
        self.prepare_key_shares(&offered_groups, &share_only);
        let extras: alloc::vec::Vec<crate::tls::codec::RawExtension> =
            cookie_ext.into_iter().collect();

        let (ch2_wire, offered) = self.build_client_hello(
            self.client_random,
            &self.offered_suites.clone(),
            &self.offered_groups.clone(),
            &share_only,
            &extras,
        )?;
        self.core.emit_handshake(&ch2_wire);
        self.offered_extensions = offered;
        self.hrr = Some(HrrSelection {
            suite: hrr.cipher_suite,
            group: selected_group,
        });
        // Stay in WaitServerHello for the real ServerHello.
        Ok(())
    }

    fn key_agreement(&self, group: NamedGroup, server_pub: &[u8]) -> Result<Secret, Error> {
        let eph = self.ec_eph.as_ref().ok_or(Error::InappropriateState)?;
        match group {
            NamedGroup::X25519 => {
                let peer: [u8; 32] = server_pub.try_into().map_err(|_| Error::Decode)?;
                let peer = X25519PublicKey::from_bytes(peer);
                // RFC 8446 §7.4.2: reject the all-zero (small-order) DH output.
                let shared = eph
                    .x25519
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                let secret = Secret::new(&shared);
                Ok(secret)
            }
            NamedGroup::SECP256R1 => {
                // Uncompressed form only (RFC 8446 §4.2.8.2).
                let peer = kex::peer_point(CurveId::P256, server_pub)?;
                let shared = eph
                    .p256
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                let secret = Secret::new(&shared);
                Ok(secret)
            }
            NamedGroup::SECP384R1 => {
                // Uncompressed form only (RFC 8446 §4.2.8.2).
                let peer = kex::peer_point(CurveId::P384, server_pub)?;
                let shared = eph
                    .p384
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::PeerMisbehaved)?;
                let secret = Secret::new(&shared);
                Ok(secret)
            }
            NamedGroup::X25519MLKEM768 => {
                // Server share: ML-KEM ciphertext (1088) ‖ X25519 key (32).
                if server_pub.len() != CIPHERTEXT_BYTES + 32 {
                    return Err(Error::Decode);
                }
                let mut ct = [0u8; CIPHERTEXT_BYTES];
                ct.copy_from_slice(&server_pub[..CIPHERTEXT_BYTES]);
                let peer: [u8; 32] = server_pub[CIPHERTEXT_BYTES..]
                    .try_into()
                    .map_err(|_| Error::Decode)?;
                let peer = X25519PublicKey::from_bytes(peer);
                let dk = self.mlkem.as_ref().ok_or(Error::IllegalParameter)?;
                let ml_ss = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
                // RFC 8446 §7.4.2: reject the all-zero X25519 contribution.
                // The ML-KEM contribution remains pristine even if X25519 is
                // small-order, but TLS 1.3 mandates aborting either way.
                let x_ss = eph
                    .x25519
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::IllegalParameter)?;
                // Combined secret: ML-KEM shared secret first, then X25519.
                let mut combined = crate::Zeroizing::new([0u8; 64]);
                combined[..32].copy_from_slice(&ml_ss);
                combined[32..].copy_from_slice(&x_ss);
                let secret = Secret::new(&combined[..]);
                Ok(secret)
            }
            _ => Err(Error::HandshakeFailure),
        }
    }

    /// Whether any ephemeral key-exchange secret is still held (tests).
    #[cfg(test)]
    pub(crate) fn holds_ephemeral_keys(&self) -> bool {
        self.ec_eph.is_some() || self.mlkem.is_some() || self.mlkem_seeds.iter().any(|&b| b != 0)
    }

    /// The ephemeral (EC)DHE keys; only called while building a hello,
    /// before the ServerHello drops them (checked by the caller).
    fn eph(&self) -> &EcEphemerals {
        self.ec_eph
            .as_ref()
            .expect("ephemeral keys live until the ServerHello")
    }

    /// The ML-KEM-768 key, derived from its seeds on first use (and the
    /// seeds wiped: the key keeps its own zeroizing copy).
    fn mlkem768(&mut self) -> &MlKem768DecapsKey {
        let seeds = &mut self.mlkem_seeds;
        self.mlkem.get_or_insert_with(|| {
            let (d, z) = seeds[..64].split_at(32);
            let (dk, _) = MlKem768DecapsKey::from_seeds(
                d.try_into().expect("32-byte seed"),
                z.try_into().expect("32-byte seed"),
            );
            crate::Zeroize::zeroize(&mut seeds[..64]);
            dk
        })
    }

    /// Computes the `key_exchange` value of every group among `groups`
    /// (narrowed to `share_only` when that is non-empty) that
    /// [`Self::build_client_hello`] will carry a share for and that no
    /// earlier hello carried, into `key_shares`; the ML-KEM keys are
    /// derived here. The X25519 public key is computed once for the two
    /// default groups that carry it (X25519 and X25519MLKEM768); the NIST
    /// hybrids (share-less by default) go through the `kex` helpers that
    /// own the RFC 10024 layout.
    fn prepare_key_shares(&mut self, groups: &[NamedGroup], share_only: &[NamedGroup]) {
        // Hellos are only built before the ServerHello, while the keys
        // still exist.
        if self.ec_eph.is_none() {
            return;
        }
        let mut x25519_pub: Option<X25519PublicKey> = None;
        for &g in groups {
            if (!share_only.is_empty() && !share_only.contains(&g))
                || self.key_shares.iter().any(|(k, _)| *k == g)
            {
                continue;
            }
            let share = match g {
                NamedGroup::X25519 => x25519_pub
                    .get_or_insert_with(|| self.eph().x25519.public_key())
                    .as_bytes()
                    .to_vec(),
                NamedGroup::SECP256R1 => self.eph().p256.public_key().to_sec1(),
                NamedGroup::SECP384R1 => self.eph().p384.public_key().to_sec1(),
                NamedGroup::X25519MLKEM768 => {
                    // RFC 9954 §3.1: ML-KEM-768 encapsulation key ‖ X25519
                    // key.
                    let x = *x25519_pub.get_or_insert_with(|| self.eph().x25519.public_key());
                    let mut share = self.mlkem768().encapsulation_key().to_bytes().to_vec();
                    share.extend_from_slice(x.as_bytes());
                    share
                }
                _ => continue,
            };
            self.key_shares.push((g, share));
        }
    }

    pub(crate) fn on_encrypted_extensions(
        &mut self,
        msg_type: u8,
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::ENCRYPTED_EXTENSIONS {
            return Err(Error::UnexpectedMessage);
        }
        // RFC 8446 §4.3.1: the message is exactly the extensions vector;
        // trailing bytes are a malformed message, not padding. It follows the
        // 4-byte handshake header.
        let mut c = ReadCursor::new(raw.get(4..).ok_or(Error::Decode)?);
        let block = c.vec_u16()?;
        c.expect_empty()?;
        let extensions = crate::tls::codec::parse_extensions(block)?;
        self.check_responses(&extensions, ext::ServerMessage::EncryptedExtensions)?;
        for (ty, ext_body) in &extensions {
            match *ty {
                // RFC 6066 §3: the acknowledgement is empty.
                ExtensionType::SERVER_NAME => {
                    if !ext_body.is_empty() {
                        return Err(Error::Decode);
                    }
                }
                // The server's own groups are for a later connection (RFC 8446
                // §4.2.7), which we do not use them for.
                ExtensionType::SUPPORTED_GROUPS => {
                    ext::parse_supported_groups(ext_body)?;
                }
                ExtensionType::ALPN => {
                    let names = ext::parse_alpn(ext_body)?;
                    if names.len() != 1 {
                        // RFC 7301: server MUST select exactly one protocol.
                        return Err(Error::IllegalParameter);
                    }
                    // The picked protocol must have been in our offer.
                    if !self
                        .config
                        .common
                        .alpn_protocols
                        .iter()
                        .any(|p| p == &names[0])
                    {
                        return Err(Error::IllegalParameter);
                    }
                    self.alpn_negotiated = Some(names.into_iter().next().unwrap());
                }
                ExtensionType::RECORD_SIZE_LIMIT => {
                    let limit = ext::parse_record_size_limit(ext_body)?;
                    self.core.set_peer_record_size_limit(limit);
                    self.core.confirm_record_limit(
                        self.config
                            .common
                            .record_size_limit
                            .ok_or(Error::UnsupportedExtension)?,
                    )?;
                }
                // `check_responses` lets no other through.
                _ => return Err(Error::IllegalParameter),
            }
        }

        self.core.transcript.update(raw);

        self.state = State::WaitCertificate;
        Ok(())
    }

    pub(crate) fn on_certificate(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        // mTLS: the server's `CertificateRequest` may precede `Certificate`.
        if msg_type == hs_type::CERTIFICATE_REQUEST {
            // RFC 8446 §4.3.2: at most one CertificateRequest precedes the
            // server `Certificate` in the handshake flow. A second one here
            // is a protocol violation - reject it like any other unexpected
            // message rather than letting it grow the transcript.
            if self.cert_request_received {
                return Err(Error::UnexpectedMessage);
            }
            let cr = super::peer::parse_certificate_request_13(body)?;
            self.cr_signature_algorithms = cr.signature_algorithms;
            self.cert_request_received = true;
            self.core.transcript.update(raw);
            // Stay in WaitCertificate - Certificate is the next message.
            return Ok(());
        }
        // Nor a `CompressedCertificate` (RFC 8879): we never offer it.
        if msg_type != hs_type::CERTIFICATE {
            return Err(Error::UnexpectedMessage);
        }
        let entries = CertificateList::decode(body, CertificateFormat::Tls13Server)?;
        // RFC 8446 §4.4.2.4: an empty list from a server is `decode_error`.
        if entries.len() == 0 {
            return Err(Error::Decode);
        }
        // Staples are kept as they came, with the certificate they came with:
        // only `judge_server` knows whether and against what they are judged.
        let mut stapled_crl: Option<Vec<u8>> = None;
        let mut stapled_ocsp: Vec<Option<Vec<u8>>> = Vec::with_capacity(entries.len());
        for (index, extensions) in entries.extensions().enumerate() {
            self.check_responses(extensions, ext::ServerMessage::Certificate)?;
            let mut ocsp = None;
            for (ty, data) in extensions {
                match *ty {
                    // RFC 8446 §4.4.2.1 allows an OCSP response on every
                    // certificate.
                    ExtensionType::STATUS_REQUEST => {
                        ocsp = Some(ext::parse_certificate_status(data)?);
                    }
                    ExtensionType::STAPLED_CRL if index == 0 => {
                        stapled_crl = Some(data.clone());
                    }
                    _ => return Err(Error::IllegalParameter),
                }
            }
            stapled_ocsp.push(ocsp);
        }
        self.peer_stapled_crl = stapled_crl;
        self.peer_ocsp_responses = stapled_ocsp;
        self.cert_chain = crate::tls::CertChain::new(entries.into_chain());
        self.core.transcript.update(raw);
        self.state = State::WaitCertificateVerify;
        Ok(())
    }

    pub(crate) fn on_certificate_verify(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE_VERIFY {
            return Err(Error::UnexpectedMessage);
        }
        let mut c = ReadCursor::new(body);
        let scheme = SignatureScheme(c.u16()?);
        let signature = c.vec_u16()?.to_vec();
        c.expect_empty()?;

        // RFC 8446 §4.4.3: the rsa_pkcs1_* schemes MUST NOT appear in
        // `CertificateVerify` (they are reserved for legacy chain signatures
        // in `signature_algorithms_cert` only). Reject before any
        // verification work.
        if scheme.is_rsa_pkcs1() {
            return Err(Error::IllegalParameter);
        }
        // RFC 8446 §4.4.3: "The receiver of a CertificateVerify message MUST
        // verify that the signature algorithm was one offered in
        // `signature_algorithms`." A scheme we never advertised is a
        // protocol violation - reject it before any verification work.
        if !ext::handshake_schemes(&self.config.common.signature_policy, false).contains(&scheme) {
            return Err(Error::IllegalParameter);
        }

        let chain = self.cert_chain.as_ref().ok_or(Error::InappropriateState)?;
        let leaf_key = super::peer::judge_server(
            &self.config.common,
            self.server_name.as_ref(),
            &super::peer::ServerEvidence {
                chain,
                stapled: super::peer::Stapled {
                    ocsp: &self.peer_ocsp_responses,
                    crl: self.peer_stapled_crl.as_deref(),
                },
            },
            // The scheme alone decides which keys fit, and the signature
            // check holds the key to it.
            |_| Ok(()),
        )?;

        let th = self.core.transcript.current_hash();
        let content = certificate_verify_content(true, th.as_slice());
        verify_signature(
            scheme,
            &leaf_key,
            &content,
            &signature,
            &self.config.common.signature_policy,
        )?;
        self.peer_signature_scheme = Some(scheme);
        self.core.transcript.update(raw);
        self.state = State::WaitFinished;
        Ok(())
    }

    fn on_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Error::UnexpectedMessage);
        }
        let hs = self.hs.as_mut().ok_or(Error::InappropriateState)?;
        let suite = hs.suite;
        let shts = &hs.server_secret;

        // Verify the server Finished over Hash(CH..CertificateVerify).
        // RFC 8446 §4.4.4: an incorrect Finished MUST terminate the
        // connection with `decrypt_error`.
        let th = self.core.transcript.current_hash();
        crate::tls::crypto::verify_finished(suite.hash, shts, th.as_slice(), body)?;
        self.core.transcript.update(raw);
        // RFC 8446 §5: no middlebox CCS after the peer's Finished, also
        // while our own flight waits for an external signature; the
        // Finished must have ended its record before that pause.
        self.core.peer_finished()?;

        // Derive the application traffic secrets over Hash(CH..server
        // Finished). Borrow ks just long enough to compute, then drop so
        // we can call other &mut self methods below.
        let (cats, sats, ems) = {
            let ks = &mut hs.ks;
            ks.enter_master();
            let th_app = self.core.transcript.current_hash();
            let cats = ks.client_application_traffic_secret(th_app.as_slice());
            let sats = ks.server_application_traffic_secret(th_app.as_slice());
            let ems = ks.exporter_master_secret(th_app.as_slice());
            (cats, sats, ems)
        };
        if let Some(kl) = self.config.common.key_log.as_ref() {
            kl.log(
                "CLIENT_TRAFFIC_SECRET_0",
                &self.client_random,
                cats.as_slice(),
            );
            kl.log(
                "SERVER_TRAFFIC_SECRET_0",
                &self.client_random,
                sats.as_slice(),
            );
            kl.log("EXPORTER_SECRET", &self.client_random, ems.as_slice());
        }
        self.exporter_secret = Some(ems);

        // mTLS: if the server sent CertificateRequest, emit Certificate +
        // CertificateVerify before our Finished. An empty Certificate is
        // wire-legal when we have no cert configured; the server may then
        // close with `certificate_required` if it demanded one.
        if self.cert_request_received {
            // RFC 8446 §4.4.3: the scheme MUST be one the CertificateRequest
            // offered. A configured key that can sign under none of them is
            // "no appropriate certificate": send an empty Certificate (and
            // no CertificateVerify) and let the server's policy decide.
            let scheme = self.client_cert_scheme();
            self.send_client_certificate(scheme.is_some());
            if let Some(scheme) = scheme {
                let external = self
                    .config
                    .common
                    .identity
                    .as_deref()
                    .is_some_and(|cc| matches!(cc.key, SigningKey::External { .. }));
                if external {
                    // External mTLS key: stash the flight continuation and
                    // yield; the caller signs and resumes via
                    // `provide_signature`.
                    let th = self.core.transcript.current_hash();
                    let content = certificate_verify_content(false, th.as_slice());
                    self.pending_flight = Some(PendingClientFlight {
                        scheme,
                        content,
                        suite,
                        cats,
                        sats,
                    });
                    self.state = State::AwaitingCertVerifySignature;
                    return Ok(());
                }
                self.send_client_certificate_verify(scheme)?;
            }
        }
        self.finish_client_flight(suite, cats, sats)
    }

    /// The client flight tail shared by the inline and external-signing paths:
    /// emits the client `Finished` and installs the 1-RTT application keys.
    fn finish_client_flight(
        &mut self,
        suite: SuiteParams,
        cats: Secret,
        sats: Secret,
    ) -> Result<(), Error> {
        let hs = self.hs.as_ref().ok_or(Error::InappropriateState)?;
        let chts = &hs.client_secret;
        let th_for_cfin = self.core.transcript.current_hash();
        let verify_data = finished_verify_data(suite.hash, chts, th_for_cfin.as_slice());
        let finished = build_finished(verify_data.as_slice());
        self.core.emit_handshake(&finished);

        // The flight - CertificateVerify, Finished - must be queued before
        // the handshake may count as complete.
        self.core.check_write_error()?;

        // Carry the handshake's negotiated inbound limit across the key change.
        let inbound_limit = self.core.record_size_limits().1;
        self.core.set_write(suite.crypter(&cats));
        let read = suite.crypter(&sats);
        self.core.install_application(
            read,
            inbound_limit,
            TrafficSecrets::new(suite, sats, cats),
        )?;
        // No further transcript hash is needed, so stop buffering handshake
        // bytes: post-handshake `KeyUpdate` traffic must not grow the heap for
        // the life of the connection.
        self.core.transcript.seal();
        self.state = State::Connected;
        Ok(())
    }

    /// mTLS external signing: emits the client `CertificateVerify` with the
    /// caller-supplied `signature`, then finishes the flight.
    ///
    /// Only valid while the flight is actually suspended
    /// ([`State::AwaitingCertVerifySignature`]); in any other state -
    /// notably after a fatal error or alert closed the connection - it is
    /// [`Error::InappropriateState`] and emits nothing.
    pub(crate) fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        // Nothing follows our own close_notify, the rest of a flight
        // included.
        if self.state != State::AwaitingCertVerifySignature || self.core.sent_close_notify() {
            return Err(Error::InappropriateState);
        }
        let pf = self
            .pending_flight
            .take()
            .ok_or(Error::InappropriateState)?;
        self.emit_client_certificate_verify(pf.scheme, signature);
        self.finish_client_flight(pf.suite, pf.cats, pf.sats)
    }

    /// If the client flight is suspended awaiting an external signature, returns
    /// the IANA scheme code point and the bytes to sign.
    pub(crate) fn pending_signature(&self) -> Option<(SignatureScheme, Vec<u8>)> {
        self.pending_flight
            .as_ref()
            .map(|pf| (pf.scheme, pf.content.clone()))
    }
}

impl ClientConnection {
    /// The scheme our `CertificateVerify` will use: the configured client
    /// key's TLS 1.3 scheme (or, for an external key, its first acceptable
    /// scheme) restricted to the server's `CertificateRequest`
    /// `signature_algorithms` (RFC 8446 §4.4.3). `None` when no client cert
    /// is configured or the key can sign under none of the offered schemes.
    fn client_cert_scheme(&self) -> Option<SignatureScheme> {
        self.config
            .common
            .identity
            .as_deref()?
            .scheme_for_request(&self.cr_signature_algorithms)
    }

    /// mTLS: emit a `Certificate` carrying our configured chain, or an empty
    /// chain when `present` is false (no client cert configured, or none
    /// signable under a scheme the server offered).
    fn send_client_certificate(&mut self, present: bool) {
        let mut msg = alloc::vec![hs_type::CERTIFICATE];
        with_len_u24(&mut msg, |b| {
            b.push(0); // certificate_request_context: empty
            with_len_u24(b, |list| {
                if !present {
                    // Empty CertificateEntry list: "no certificate".
                } else if let Some(cc) = self.config.common.identity.as_deref() {
                    for cert in cc.chain() {
                        with_len_u24(list, |c| c.extend_from_slice(cert));
                        with_len_u16(list, |_| {});
                    }
                }
            });
        });
        self.core.emit_handshake(&msg);
    }

    /// mTLS: sign the running transcript with the configured client key and
    /// emit a `CertificateVerify` under `scheme` (already checked against
    /// the server's CertificateRequest by [`Self::client_cert_scheme`]).
    fn send_client_certificate_verify(&mut self, scheme: SignatureScheme) -> Result<(), Error> {
        let cc = self
            .config
            .common
            .identity
            .as_deref()
            .ok_or(Error::InappropriateState)?;
        let th = self.core.transcript.current_hash();
        let content = certificate_verify_content(false, th.as_slice());
        // No RNG is threaded through the client state machine: the shared
        // signer derives the PSS salt deterministically.
        let signature = crate::tls::crypto::sign::sign_client_certificate_verify(
            &cc.key,
            scheme,
            &content,
            self.signing_seed.take(),
            ProtocolVersion::TLSv1_3,
        )?;
        self.emit_client_certificate_verify(scheme, &signature);
        Ok(())
    }

    /// Builds and emits the client mTLS `CertificateVerify` from a negotiated
    /// `scheme` and the produced `signature` bytes.
    fn emit_client_certificate_verify(&mut self, scheme: SignatureScheme, signature: &[u8]) {
        let mut msg = alloc::vec![hs_type::CERTIFICATE_VERIFY];
        with_len_u24(&mut msg, |b| {
            b.extend_from_slice(&scheme.0.to_be_bytes());
            with_len_u16(b, |s| s.extend_from_slice(signature));
        });
        self.core.emit_handshake(&msg);
    }
}

impl Engine13 for ClientConnection {
    fn core(&mut self) -> &mut ConnectionCore {
        &mut self.core
    }

    fn handle_handshake(&mut self, msg: &[u8]) -> Result<(), Error> {
        self.dispatch_handshake(msg)
    }

    fn handshake_completed(&self) -> bool {
        self.is_handshake_complete()
    }

    fn close(&mut self, reason: CloseReason) {
        ClientConnection::close(self, reason);
    }

    /// The ServerHello selected TLS 1.2: the rest of the server's flight
    /// must not be parsed by this engine. The version-spanning front-end
    /// re-feeds it to a TLS 1.2 engine seeded with our sent ClientHello.
    fn handed_off(&self) -> bool {
        self.downgrade_to_tls12
    }
}

fn is_hello_retry_request(random: &Random) -> bool {
    random == &crate::tls::codec::HRR_RANDOM
}

/// Builds a `Finished` handshake message from its `verify_data`.
fn build_finished(verify_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + verify_data.len());
    out.push(hs_type::FINISHED);
    let len = verify_data.len();
    out.extend_from_slice(&[
        len.to_le_bytes()[2],
        len.to_le_bytes()[1],
        len.to_le_bytes()[0],
    ]);
    out.extend_from_slice(verify_data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::tls::ContentType;
    use crate::tls::codec::{ClientHello, ExtensionType, read_record};
    use crate::tls::conn::{host, loopback};

    #[test]
    fn client_hello_is_well_formed() {
        let mut rng = HmacDrbg::<Sha256>::new(b"p8-client", b"nonce", &[]);
        let config = ClientConfig::new(RootCertStore::new());
        let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
        assert!(client.is_handshaking());

        let out = client.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        assert_eq!(rec.len, out.len());

        let mut c = ReadCursor::new(rec.fragment);
        assert_eq!(c.u8().unwrap(), hs_type::CLIENT_HELLO);
        let body = c.vec_u24().unwrap();
        let ch = ClientHello::decode(body).unwrap();

        let defaults: Vec<_> = default_suites(ProtocolVersion::TLSv1_3)
            .iter()
            .map(|p| p.suite)
            .collect();
        assert_eq!(ch.cipher_suites.len(), 3);
        assert_eq!(ch.cipher_suites, defaults);
        assert!(ch.session_id.is_empty());
        for ty in [
            ExtensionType::SERVER_NAME,
            ExtensionType::SUPPORTED_GROUPS,
            ExtensionType::SIGNATURE_ALGORITHMS,
            ExtensionType::SUPPORTED_VERSIONS,
            ExtensionType::KEY_SHARE,
        ] {
            assert!(ext::find(&ch.extensions, ty).is_some());
        }
        // Every implemented group is offered; the key_share carries the
        // `DEFAULT_SHARE_GROUPS` (x25519mlkem768, x25519, secp256r1) and
        // leaves the rest to a HelloRetryRequest.
        let sg = ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap();
        assert_eq!(ext::parse_supported_groups(sg).unwrap(), NamedGroup::TLS13);
        let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
        let shares = ext::parse_client_key_shares(ks).unwrap();
        let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(share_groups, DEFAULT_SHARE_GROUPS);
    }

    /// Neither hello asks for tickets or offers a PSK, and the one for both
    /// versions leaves out the `session_ticket` of TLS 1.2 as well.
    #[test]
    fn client_hellos_ask_for_no_tickets() {
        for offer_tls12 in [false, true] {
            let mut config = ClientConfig::new(RootCertStore::new());
            config.offer_tls12 = offer_tls12;
            let mut rng = HmacDrbg::<Sha256>::new(b"ch-no-tickets", b"nonce", &[]);
            let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
            let out = client.write_tls();
            let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
            let ch = ClientHello::decode(&msg[4..]).unwrap();
            assert!(ch.session_id.is_empty());
            for ty in [
                ExtensionType::PSK_KEY_EXCHANGE_MODES,
                ExtensionType::PRE_SHARED_KEY,
                ExtensionType::EARLY_DATA,
                ExtensionType::SESSION_TICKET,
                ExtensionType::SERVER_CERTIFICATE_TYPE,
                ExtensionType::CLIENT_CERTIFICATE_TYPE,
            ] {
                assert!(ext::find(&ch.extensions, ty).is_none(), "{ty:?}");
            }
        }
    }

    #[test]
    fn rejects_garbage_server_hello() {
        let mut rng = HmacDrbg::<Sha256>::new(b"p8-client-2", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), host("h"), &mut rng)
                .unwrap();
        let _ = client.write_tls();
        // A handshake record claiming to be a (truncated) ServerHello.
        client.read_tls(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]);
        assert!(client.process_new_packets().is_err());
    }

    // RFC 8446 §4.1.3: the ServerHello MUST echo the ClientHello's
    // `legacy_session_id`. This client always offers an empty session id, so a
    // ServerHello that echoes a non-empty one is a protocol violation and must
    // abort with illegal_parameter (fail-closed hardening).
    #[test]
    fn rejects_server_hello_with_nonempty_session_id_echo() {
        let mut rng = HmacDrbg::<Sha256>::new(b"sh-sid-echo", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), host("h"), &mut rng)
                .unwrap();
        let _ = client.write_tls();

        // A ServerHello with a non-HRR random, a non-empty session_id, and an
        // otherwise plausible suite. The session_id echo check fires before any
        // suite/version/key_share processing, so this minimal SH reaches it.
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: alloc::vec![0xab; 4], // non-empty: we offered empty
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04],)],
        };
        let raw = sh.encode();
        // `on_server_hello` takes the message body (after the u24 length).
        let mut c = ReadCursor::new(&raw);
        assert_eq!(c.u8().unwrap(), hs_type::SERVER_HELLO);
        let body = c.vec_u24().unwrap();

        let err = client
            .on_server_hello(hs_type::SERVER_HELLO, body, &raw)
            .unwrap_err();
        assert!(matches!(err, Error::IllegalParameter));
    }

    // RFC 8446 §4.2: a TLS 1.3 handshake message must not contain two
    // extensions with the same type. The EE walker rejects duplicates
    // with `illegal_parameter`.
    #[test]
    fn client_rejects_duplicate_ee_extension() {
        let mut rng = HmacDrbg::<Sha256>::new(b"h1-ee-dup", b"nonce", &[]);
        let mut config = ClientConfig::new(RootCertStore::new());
        // Offer "h2" so the ALPN extension survives the offer-match gate
        // and we actually exercise the duplicate-detection path. (Without
        // this, the second `alpn` is fine on its own but the test would
        // be checking the wrong code path.)
        config.options().alpn_protocols.push(b"h2".to_vec());
        let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        // One ALPN extension carrying a single protocol "h2".
        // ProtocolNameList: u16 length, then one entry (u8 length || bytes).
        let alpn_body: alloc::vec::Vec<u8> = alloc::vec![
            0x00, 0x03, // protocol_name_list length = 3
            0x02, // entry length 2
            b'h', b'2',
        ];
        // Wire bytes for one extension: type(2) || length(2) || body.
        let mut ext = alloc::vec::Vec::new();
        ext.extend_from_slice(&(ExtensionType::ALPN.0).to_be_bytes());
        ext.extend_from_slice(&u16::try_from(alpn_body.len()).unwrap().to_be_bytes());
        ext.extend_from_slice(&alpn_body);
        // Duplicate it.
        let mut all_exts = ext.clone();
        all_exts.extend_from_slice(&ext);
        // EE body = extensions_block_len(2) || all_exts.
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&u16::try_from(all_exts.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&all_exts);
        // Handshake header: msg_type(1=EE)=8 || length_u24 || body.
        let mut raw = alloc::vec::Vec::new();
        raw.push(hs_type::ENCRYPTED_EXTENSIONS);
        raw.push(0x00);
        raw.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        raw.extend_from_slice(&body);

        let err = client
            .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw)
            .unwrap_err();
        assert!(matches!(err, Error::IllegalParameter));
    }

    /// TLS-CORE-7(b) - RFC 8446 §4.3.1: EncryptedExtensions is exactly one
    /// extensions vector; bytes after it are a malformed message.
    #[test]
    fn client_rejects_trailing_bytes_after_ee_extensions() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ee-trailing", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), host("h"), &mut rng)
                .unwrap();
        // EE body = extensions_len(2)=0 ‖ one stray byte.
        let body = [0u8, 0, 0xFF];
        let mut raw = alloc::vec![
            hs_type::ENCRYPTED_EXTENSIONS,
            0x00,
            0x00,
            u8::try_from(body.len()).unwrap()
        ];
        raw.extend_from_slice(&body);
        assert!(
            client
                .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw)
                .is_err()
        );
        // Control: the same message without the stray byte parses.
        let raw_ok = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0x00, 0x00, 0x02, 0x00, 0x00];
        client
            .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw_ok)
            .unwrap();
    }

    /// A client whose clock has no reading and with no configured
    /// `verification_time` used to validate the server chain with no
    /// reference time at all - every notBefore / notAfter check skipped. It
    /// is now `NoVerificationTime`; with a configured time (or a clock
    /// reading) the chain passes and the handshake fails only later, on the
    /// mismatched CertificateVerify scheme.
    #[test]
    fn chain_verification_without_a_clock_fails_closed() {
        let key = crate::test_util::rsa_test_key_a();
        let validity = crate::x509::Validity::new(
            crate::x509::Time::utc(2024, 1, 1, 0, 0, 0),
            crate::x509::Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let der = crate::x509::Certificate::rsa_server_cert(
            &key,
            &crate::x509::DistinguishedName::common_name("loopback.example"),
            &validity,
            "loopback.example",
        )
        .to_der()
        .to_vec();
        let roots = || {
            let mut r = RootCertStore::new();
            r.add_der(der.clone()).unwrap();
            r
        };
        struct Stopped;
        impl crate::tls::Clock for Stopped {
            fn unix_seconds(&self) -> Option<u64> {
                None
            }
        }
        let verify_with = |time: Option<crate::x509::Time>, clock: bool| {
            let mut config = ClientConfig::new(roots());
            config.options().verification_time = time;
            if !clock {
                config.options().clock = alloc::sync::Arc::new(Stopped);
            }
            let mut rng = HmacDrbg::<Sha256>::new(b"no-clock-13", b"nonce", &[]);
            let mut client = ClientConnection::new(config, loopback(), &mut rng).unwrap();
            client.core.transcript.set_alg(HashAlg::Sha256);
            client.cert_chain = crate::tls::CertChain::new(alloc::vec![der.clone()]);
            client.state = State::WaitCertificateVerify;
            // CertificateVerify { ecdsa_secp256r1_sha256, 256 zero bytes }:
            // a scheme that cannot match the RSA leaf, so a chain that
            // passes surfaces as `PeerMisbehaved` (a merely wrong RSA
            // signature would itself be `DecryptError`).
            let mut body = 0x0403u16.to_be_bytes().to_vec();
            body.extend_from_slice(&256u16.to_be_bytes());
            body.extend_from_slice(&[0u8; 256]);
            let mut raw = alloc::vec![hs_type::CERTIFICATE_VERIFY, 0];
            raw.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            raw.extend_from_slice(&body);
            client.on_certificate_verify(hs_type::CERTIFICATE_VERIFY, &body, &raw)
        };
        let verify = |time| verify_with(time, true);
        let pinned = Some(crate::x509::Time::utc(2025, 6, 1, 0, 0, 0));
        let with_time = verify(pinned.clone());
        assert!(matches!(with_time, Err(Error::PeerMisbehaved)));

        let no_time = verify(None);

        assert!(matches!(no_time, Err(Error::PeerMisbehaved)));

        // No pinned time and a clock with no reading: refused before any
        // certificate check, with an error that does not blame the peer.
        assert_eq!(
            verify_with(None, false).err(),
            Some(Error::NoVerificationTime)
        );
        assert!(matches!(
            verify_with(pinned, false),
            Err(Error::PeerMisbehaved)
        ));
    }

    /// The manual EncryptedExtensions walk caps the extension count at
    /// `MAX_EXTENSIONS` so its linear duplicate scan cannot be driven
    /// quadratic by an attacker stuffing tens of thousands of (distinct,
    /// otherwise-ignored) extensions into the EE body. The over-limit case
    /// is rejected with `Decode`; exactly `MAX_EXTENSIONS` is fine.
    #[test]
    fn client_caps_ee_extension_count() {
        use crate::tls::limits::MAX_EXTENSIONS;

        // Build an EE body with `n` distinct empty extensions of unknown
        // (GREASE-ish) types.
        fn ee_with_n_exts(n: usize) -> alloc::vec::Vec<u8> {
            let mut all_exts = alloc::vec::Vec::new();
            for i in 0..n {
                // Distinct unknown extension type; empty body.
                let ty = 0x1a1a_u16.wrapping_add(u16::try_from(i).unwrap());
                all_exts.extend_from_slice(&ty.to_be_bytes());
                all_exts.extend_from_slice(&0u16.to_be_bytes());
            }
            let mut body = alloc::vec::Vec::new();
            body.extend_from_slice(&u16::try_from(all_exts.len()).unwrap().to_be_bytes());
            body.extend_from_slice(&all_exts);
            let mut raw = alloc::vec::Vec::new();
            raw.push(hs_type::ENCRYPTED_EXTENSIONS);
            raw.push(0x00);
            raw.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            raw.extend_from_slice(&body);
            raw
        }

        // Exactly MAX_EXTENSIONS distinct extensions get through the cap;
        // being unsolicited they are then refused (RFC 8446 §4.2) - but with
        // `unsupported_extension`, not the cap's `Decode`.
        let mut rng = HmacDrbg::<Sha256>::new(b"h1-ee-cap-ok", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), host("h"), &mut rng)
                .unwrap();
        let err = client
            .on_encrypted_extensions(
                hs_type::ENCRYPTED_EXTENSIONS,
                &ee_with_n_exts(MAX_EXTENSIONS),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::UnsupportedExtension),
            "exactly MAX_EXTENSIONS must pass the cap, got {err:?}"
        );

        // One more crosses the ceiling and is rejected with `Decode`.
        let mut rng2 = HmacDrbg::<Sha256>::new(b"h1-ee-cap-bad", b"nonce", &[]);
        let mut client2 = ClientConnection::new(
            ClientConfig::new(RootCertStore::new()),
            host("h"),
            &mut rng2,
        )
        .unwrap();
        let err = client2
            .on_encrypted_extensions(
                hs_type::ENCRYPTED_EXTENSIONS,
                &ee_with_n_exts(MAX_EXTENSIONS + 1),
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::Decode),
            "over-limit EE extension count must be rejected with Decode, got {err:?}"
        );
    }

    /// A stapled CRL counts on an X.509 leaf whose client asked for one.
    /// Unasked it is `unsupported_extension` wherever it is (RFC 8446 §4.2),
    /// and asked for but on another entry it is refused rather than
    /// overlooked. Verification does not come into it.
    #[test]
    fn a_stapled_crl_is_taken_from_an_x509_leaf_that_was_asked() {
        // Two entries, or one, with the CRL on the one numbered `at`.
        let certificate = |entries: usize, at: Option<usize>| {
            let crl = [(ExtensionType::STAPLED_CRL, &[0xaa][..])];
            let entries: Vec<_> = (0..entries)
                .map(|index| if at == Some(index) { &crl[..] } else { &[] })
                .collect();
            certificate_body(&entries)
        };
        for (asked, at, expected) in [
            (true, None, Ok(None)),
            (true, Some(0), Ok(Some(&[0xaa][..]))),
            (true, Some(1), Err(Error::IllegalParameter)),
            (false, None, Ok(None)),
            (false, Some(0), Err(Error::UnsupportedExtension)),
            (false, Some(1), Err(Error::UnsupportedExtension)),
        ] {
            let mut rng = HmacDrbg::<Sha256>::new(b"crl-placement", b"nonce", &[]);
            let config = ClientConfig::new(RootCertStore::new())
                .configure(|opts| opts.request_stapled_crl = asked);
            let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
            client.state = State::WaitCertificate;
            let body = certificate(2, at);
            let result = client.on_certificate(hs_type::CERTIFICATE, &body, &body);
            assert_eq!(
                result.map(|()| client.peer_stapled_crl()),
                expected,
                "{asked} {at:?}"
            );
        }
    }

    type Extensions<'a> = &'a [(ExtensionType, &'a [u8])];

    fn extension_block(extensions: Extensions<'_>) -> Vec<u8> {
        let mut block = Vec::new();
        crate::tls::codec::with_len_u16(&mut block, |b| {
            for (ty, body) in extensions {
                b.extend_from_slice(&ty.0.to_be_bytes());
                crate::tls::codec::with_len_u16(b, |b| b.extend_from_slice(body));
            }
        });
        block
    }

    /// A server's `Certificate` body, one entry for each list of extensions.
    fn certificate_body(entries: &[Extensions<'_>]) -> Vec<u8> {
        let mut body = alloc::vec![0u8];
        with_len_u24(&mut body, |list| {
            for extensions in entries {
                with_len_u24(list, |der| der.extend_from_slice(&[0x30, 0x00]));
                list.extend_from_slice(&extension_block(extensions));
            }
        });
        body
    }

    const SIGNED_CERTIFICATE_TIMESTAMP: ExtensionType = ExtensionType(0x0012);
    const GREASE: ExtensionType = ExtensionType(0x1a1a);

    /// Every extension of every entry in a server's `Certificate` is judged:
    /// one we did not send is `unsupported_extension`, one that has no place
    /// there `illegal_parameter` (RFC 8446 §4.2). An OCSP response may be on
    /// any certificate, and its framing is read wherever it is.
    #[test]
    fn every_extension_of_a_server_certificate_is_judged() {
        type Entry<'a> = Extensions<'a>;
        type Case<'a> = (&'a [Entry<'a>], Result<&'a [Option<u8>], Error>);
        const PLAIN: Entry<'_> = &[];
        const OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 1, 0xaa])];
        const OTHER_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 1, 0xbb])];
        const EMPTY_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 0])];
        const CUT_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 2, 0xaa])];
        const NO_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[2, 0, 0, 1, 0xaa])];
        const SCT: Entry<'_> = &[(SIGNED_CERTIFICATE_TIMESTAMP, &[0, 0])];
        const UNKNOWN: Entry<'_> = &[(GREASE, &[])];
        const ALPN: Entry<'_> = &[(ExtensionType::ALPN, &[0, 3, 2, b'h', b'2'])];
        const COOKIE: Entry<'_> = &[(ExtensionType::COOKIE, &[0, 1, 1])];
        const KEY_SHARE: Entry<'_> = &[(ExtensionType::KEY_SHARE, &[0, 29])];
        const VERSIONS: Entry<'_> = &[(ExtensionType::SUPPORTED_VERSIONS, &[3, 4])];
        let unsupported = || Err(Error::UnsupportedExtension);
        let illegal = || Err(Error::IllegalParameter);
        let cases: &[Case<'_>] = &[
            (&[], Err(Error::Decode)),
            (&[PLAIN, PLAIN], Ok(&[None, None])),
            (&[OCSP, OTHER_OCSP], Ok(&[Some(0xaa), Some(0xbb)])),
            (&[PLAIN, OTHER_OCSP], Ok(&[None, Some(0xbb)])),
            (&[CUT_OCSP], Err(Error::Decode)),
            (&[PLAIN, CUT_OCSP], Err(Error::Decode)),
            (&[PLAIN, EMPTY_OCSP], Err(Error::Decode)),
            (&[NO_OCSP], illegal()),
            (&[PLAIN, NO_OCSP], illegal()),
            (&[SCT], unsupported()),
            (&[OCSP, SCT], unsupported()),
            (&[UNKNOWN], unsupported()),
            (&[PLAIN, UNKNOWN], unsupported()),
            (&[ALPN], unsupported()),
            (&[COOKIE], unsupported()),
            (&[KEY_SHARE], illegal()),
            (&[PLAIN, VERSIONS], illegal()),
        ];
        for (index, (entries, expected)) in cases.iter().enumerate() {
            let mut rng = HmacDrbg::<Sha256>::new(b"certificate-extensions", b"nonce", &[]);
            let config = ClientConfig::new(RootCertStore::new());
            let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
            client.state = State::WaitCertificate;
            let body = certificate_body(entries);
            let result = client.on_certificate(hs_type::CERTIFICATE, &body, &body);
            assert_eq!(
                result.map(|()| client.peer_ocsp_responses().to_vec()),
                expected
                    .clone()
                    .map(|staples| staples.iter().map(|s| s.map(|b| alloc::vec![b])).collect()),
                "case {index}"
            );
        }
    }

    /// A server may put into a `CertificateRequest` and a `NewSessionTicket`
    /// what we never sent. Unknown extensions are ignored there, among them
    /// the private code point of the stapled CRL, and known ones that have no
    /// place are refused (RFC 8446 §4.2).
    #[test]
    fn requests_and_tickets_refuse_only_misplaced_extensions() {
        let requested = |extra: &[(ExtensionType, &[u8])]| {
            let mut extensions =
                alloc::vec![(ExtensionType::SIGNATURE_ALGORITHMS, &[0, 2, 8, 7][..])];
            extensions.extend_from_slice(extra);
            let mut body = alloc::vec![0u8];
            body.extend_from_slice(&extension_block(&extensions));
            super::super::peer::parse_certificate_request_13(&body).map(|_| ())
        };
        let ticket = |extensions: &[(ExtensionType, &[u8])]| {
            let mut body = alloc::vec![0, 0, 0, 60, 0, 0, 0, 0, 1, 7, 0, 1, 9];
            body.extend_from_slice(&extension_block(extensions));
            validate_new_session_ticket(&body)
        };
        // Go's server asks for a staple and for timestamps like this.
        for (ty, body) in [
            (ExtensionType::STATUS_REQUEST, &[][..]),
            (SIGNED_CERTIFICATE_TIMESTAMP, &[]),
            (ExtensionType::COMPRESS_CERTIFICATE, &[2, 0, 1]),
            (GREASE, &[]),
            (ExtensionType::STAPLED_CRL, &[]),
        ] {
            assert_eq!(requested(&[(ty, body)]), Ok(()), "{ty:?}");
        }
        let early = (ExtensionType::EARLY_DATA, &[0, 0, 1, 0][..]);
        assert_eq!(ticket(&[early]), Ok(()));
        assert_eq!(
            ticket(&[(ExtensionType::EARLY_DATA, &[0, 1, 0])]),
            Err(Error::Decode)
        );
        for ty in [GREASE, ExtensionType::STAPLED_CRL] {
            assert_eq!(ticket(&[(ty, &[])]), Ok(()), "{ty:?}");
        }
        for ty in [
            ExtensionType::KEY_SHARE,
            ExtensionType::SERVER_NAME,
            ExtensionType::ALPN,
        ] {
            assert_eq!(requested(&[(ty, &[])]), Err(Error::IllegalParameter));
            assert_eq!(ticket(&[(ty, &[])]), Err(Error::IllegalParameter));
        }
        assert_eq!(requested(&[early]), Err(Error::IllegalParameter));
        assert_eq!(
            ticket(&[(ExtensionType::STATUS_REQUEST, &[])]),
            Err(Error::IllegalParameter)
        );
    }

    /// RFC 8446 §4.3.2 / §4.4.3: `CertificateRequest.signature_algorithms`
    /// is mandatory and the client's CertificateVerify MUST use one of the
    /// schemes it lists. The client used to ignore the list and sign with
    /// its key's own scheme; a key that cannot sign under an offered scheme
    /// must instead yield an empty Certificate.
    #[test]
    fn client_honours_certificate_request_signature_algorithms() {
        use crate::tls::opts::EngineIdentity;

        let cr = |sig_algs: Option<&[u16]>| -> Vec<u8> {
            let mut exts = Vec::new();
            if let Some(algs) = sig_algs {
                exts.extend_from_slice(&ExtensionType::SIGNATURE_ALGORITHMS.0.to_be_bytes());
                let mut list = Vec::new();
                for a in algs {
                    list.extend_from_slice(&a.to_be_bytes());
                }
                exts.extend_from_slice(&u16::try_from(list.len() + 2).unwrap().to_be_bytes());
                exts.extend_from_slice(&u16::try_from(list.len()).unwrap().to_be_bytes());
                exts.extend_from_slice(&list);
            }
            let mut body = alloc::vec![0u8]; // empty certificate_request_context
            body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
            body.extend_from_slice(&exts);
            let mut raw = alloc::vec![
                hs_type::CERTIFICATE_REQUEST,
                0,
                0,
                u8::try_from(body.len()).unwrap()
            ];
            raw.extend_from_slice(&body);
            raw
        };
        // P-384, so that a request for P-256 alone does not fit it.
        let client_with_p384 = |tag: &[u8]| {
            let mut rng = HmacDrbg::<Sha256>::new(tag, b"nonce", &[]);
            let key =
                crate::ec::BoxedEcdsaPrivateKey::try_generate(CurveId::P384, &mut rng).unwrap();
            let cc = EngineIdentity::with_ecdsa(alloc::vec![alloc::vec![0x30, 0x00]], key);
            let config = ClientConfig::new(RootCertStore::new())
                .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
            let mut c = ClientConnection::new(config, host("h"), &mut rng).unwrap();
            c.state = State::WaitCertificate;
            c
        };

        // The key's scheme is offered: it is what we will sign with.
        let mut client = client_with_p384(b"cr-offered");
        let raw = cr(Some(&[
            SignatureScheme::ECDSA_SECP256R1_SHA256.0,
            SignatureScheme::ECDSA_SECP384R1_SHA384.0,
        ]));
        client
            .on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw)
            .unwrap();
        assert_eq!(
            client.client_cert_scheme(),
            Some(SignatureScheme::ECDSA_SECP384R1_SHA384)
        );

        // Not offered: no usable scheme, so the Certificate will be empty.
        let mut client = client_with_p384(b"cr-unoffered");
        let raw = cr(Some(&[SignatureScheme::ECDSA_SECP256R1_SHA256.0]));
        client
            .on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw)
            .unwrap();
        assert_eq!(client.client_cert_scheme(), None);

        // An external key picks its first scheme the server also offered.
        let mut rng = HmacDrbg::<Sha256>::new(b"cr-external", b"nonce", &[]);
        let cc = EngineIdentity::with_external(
            alloc::vec![alloc::vec![0x30, 0x00]],
            alloc::vec![
                SignatureScheme(0x0808),
                SignatureScheme::ECDSA_SECP384R1_SHA384
            ],
        );
        let mut client = ClientConnection::new(
            ClientConfig::new(RootCertStore::new())
                .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
            host("h"),
            &mut rng,
        )
        .unwrap();
        client.state = State::WaitCertificate;
        let raw = cr(Some(&[SignatureScheme::ECDSA_SECP384R1_SHA384.0]));
        client
            .on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw)
            .unwrap();
        assert_eq!(
            client.client_cert_scheme(),
            Some(SignatureScheme::ECDSA_SECP384R1_SHA384)
        );

        // No signature_algorithms at all: missing_extension.
        let mut client = client_with_p384(b"cr-missing");
        let raw = cr(None);
        assert!(matches!(
            client.on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw),
            Err(Error::MissingExtension)
        ));
    }

    /// RFC 8446 §4.2: a server MUST NOT answer with an extension the client
    /// did not offer, and the client MUST abort with `unsupported_extension`
    /// when it does. ServerHello and HelloRetryRequest have a fixed allowed
    /// set; EncryptedExtensions is checked against what this ClientHello
    /// actually offered.
    #[test]
    fn client_rejects_unsolicited_extensions() {
        use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};

        let ee = |exts: &[(u16, Vec<u8>)]| -> Vec<u8> {
            let mut all = Vec::new();
            for (ty, body) in exts {
                all.extend_from_slice(&ty.to_be_bytes());
                all.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
                all.extend_from_slice(body);
            }
            let mut b = Vec::new();
            b.extend_from_slice(&u16::try_from(all.len()).unwrap().to_be_bytes());
            b.extend_from_slice(&all);
            let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0];
            raw.extend_from_slice(&u16::try_from(b.len()).unwrap().to_be_bytes());
            raw.extend_from_slice(&b);
            raw
        };
        let fresh = |tag: &[u8]| {
            let mut rng = HmacDrbg::<Sha256>::new(tag, b"nonce", &[]);
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), host("h"), &mut rng)
                .unwrap()
        };

        // ServerHello carrying ALPN (only legal in EncryptedExtensions).
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                ext::alpn_protocols(&[b"h2"]),
            ],
        };
        let raw = sh.encode();
        let mut client = fresh(b"unsol-sh");
        let _ = client.write_tls();
        assert!(matches!(
            client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
            Err(Error::UnsupportedExtension)
        ));

        // A server that selects a PSK nobody offered.
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType::PRE_SHARED_KEY, alloc::vec![0, 0]),
            ],
        };
        let raw = sh.encode();
        let mut client = fresh(b"unsol-psk");
        let _ = client.write_tls();
        assert_eq!(
            client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
            Err(Error::UnsupportedExtension)
        );

        // HelloRetryRequest carrying `pre_shared_key` (ServerHello-only).
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                ext::hrr_key_share(NamedGroup::SECP384R1),
                (ExtensionType::PRE_SHARED_KEY, alloc::vec![0, 0]),
            ],
        };
        let raw = hrr.encode();
        let mut client = fresh(b"unsol-hrr");
        let _ = client.write_tls();
        assert!(matches!(
            client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
            Err(Error::UnsupportedExtension)
        ));

        for exts in [
            alloc::vec![(0x0039, alloc::vec![0u8; 4])],
            alloc::vec![(0x0001u16, alloc::vec![0x01u8])], // max_fragment_length
            alloc::vec![(ExtensionType::ALPN.0, ext::alpn_protocols(&[b"h2"]).1)],
            alloc::vec![(ExtensionType::EARLY_DATA.0, Vec::new())],
            alloc::vec![(ExtensionType::SERVER_CERTIFICATE_TYPE.0, alloc::vec![2])],
            alloc::vec![(ExtensionType::CLIENT_CERTIFICATE_TYPE.0, alloc::vec![0])],
        ] {
            let mut client = fresh(b"unsol-ee");
            let _ = client.write_tls();
            let err = client
                .on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &ee(&exts))
                .unwrap_err();
            assert!(
                matches!(err, Error::UnsupportedExtension),
                "{exts:?} must be unsupported_extension, got {err:?}"
            );
        }
        // Offered, but without a place in the message, or malformed there.
        let sh = ServerHello {
            random: [0x11; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                ext::supported_groups_list(&[NamedGroup::X25519]),
            ],
        };
        let raw = sh.encode();
        let mut client = fresh(b"misplaced-sh");
        assert_eq!(
            client.on_server_hello(hs_type::SERVER_HELLO, &raw[4..], &raw),
            Err(Error::IllegalParameter)
        );
        for (ty, body, expected) in [
            (
                ExtensionType::KEY_SHARE,
                alloc::vec![0u8, 29],
                Error::IllegalParameter,
            ),
            (ExtensionType::SERVER_NAME, alloc::vec![0], Error::Decode),
            (
                ExtensionType::SUPPORTED_GROUPS,
                alloc::vec![0, 3, 0, 29],
                Error::Decode,
            ),
        ] {
            let mut client = fresh(b"misplaced-ee");
            assert_eq!(
                client.on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &ee(&[(ty.0, body)])),
                Err(expected),
                "{ty:?}"
            );
        }
        // Control: an offered extension (`supported_groups`) is accepted.
        let mut client = fresh(b"unsol-ee-ok");
        let _ = client.write_tls();
        client
            .on_encrypted_extensions(
                hs_type::ENCRYPTED_EXTENSIONS,
                &ee(&[(
                    ExtensionType::SUPPORTED_GROUPS.0,
                    ext::supported_groups_list(&[NamedGroup::X25519]).1,
                )]),
            )
            .unwrap();
    }

    /// RFC 6066 §3: an IP-literal reference identity never goes out as SNI,
    /// so a server acknowledging `server_name` in EncryptedExtensions is
    /// answering an extension the client did not send.
    #[test]
    fn client_rejects_sni_ack_when_connecting_by_ip() {
        let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0, 0, 6, 0, 4];
        raw.extend_from_slice(&ExtensionType::SERVER_NAME.0.to_be_bytes());
        raw.extend_from_slice(&[0, 0]);
        for (name, expect_ok) in [
            ("example.com", true),
            ("192.0.2.1", false),
            ("2001:db8::1", false),
        ] {
            let mut rng = HmacDrbg::<Sha256>::new(b"sni-ack-ip", b"nonce", &[]);
            let mut client = ClientConnection::new(
                ClientConfig::new(RootCertStore::new()),
                host(name),
                &mut rng,
            )
            .unwrap();
            let _ = client.write_tls();
            let res = client.on_encrypted_extensions(hs_type::ENCRYPTED_EXTENSIONS, &raw);
            if expect_ok {
                res.unwrap();
            } else {
                assert!(matches!(res, Err(Error::UnsupportedExtension)), "{name}");
            }
        }
    }

    /// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
    /// HostName." Connecting by IP omits `server_name`, on the pure-1.3 and
    /// the version-spanning hello alike; a DNS name still sends it.
    #[test]
    fn client_hello_omits_sni_for_ip_literals() {
        for offer_tls12 in [false, true] {
            for (name, sni) in [
                ("example.com", true),
                ("192.0.2.1", false),
                ("2001:db8::1", false),
                ("::ffff:192.0.2.1", false),
            ] {
                let mut cfg = ClientConfig::new(RootCertStore::new());
                cfg.offer_tls12 = offer_tls12;
                let mut rng = HmacDrbg::<Sha256>::new(b"ch-sni-ip", b"nonce", &[]);
                let mut client = ClientConnection::new(cfg, host(name), &mut rng).unwrap();
                let out = client.write_tls();
                let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
                let ch = ClientHello::decode(&msg[4..]).unwrap();
                assert_eq!(
                    ext::find(&ch.extensions, ExtensionType::SERVER_NAME).is_some(),
                    sni,
                    "{name} (offer_tls12 = {offer_tls12})"
                );
            }
        }
    }

    /// A client parked in `AwaitingCertVerifySignature` (external mTLS
    /// signer) keeps the 1-RTT secrets in `pending_flight`. A fatal error or
    /// alert used to close the connection but leave that flight in place, so
    /// a later `provide_signature` emitted CertificateVerify + Finished,
    /// installed application keys and reported the handshake complete on a
    /// dead connection. It must now refuse and emit nothing.
    #[test]
    fn provide_signature_after_failure_does_not_resurrect_connection() {
        let suspended = |seed: &[u8]| {
            let mut rng = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
            let mut client =
                ClientConnection::new(ClientConfig::new(RootCertStore::new()), host("h"), &mut rng)
                    .unwrap();
            let _ = client.write_tls();
            // Just enough handshake state for `finish_client_flight` to run.
            client.core.transcript.set_alg(HashAlg::Sha256);
            client.hs = Some(HandshakeKeys {
                suite: lookup_suite(CipherSuite::AES_128_GCM_SHA256).unwrap(),
                ks: KeySchedule::new(HashAlg::Sha256),
                client_secret: Secret::new(&[0x44; 32]),
                server_secret: Secret::new(&[0x55; 32]),
            });
            client.state = State::AwaitingCertVerifySignature;
            client.pending_flight = Some(PendingClientFlight {
                scheme: SignatureScheme(0x0403),
                content: alloc::vec![0x20; 64],
                suite: lookup_suite(CipherSuite::AES_128_GCM_SHA256).unwrap(),
                cats: Secret::new(&[0x11; 32]),
                sats: Secret::new(&[0x22; 32]),
            });
            assert!(client.pending_signature().is_some());
            client
        };
        let check_dead = |client: &mut ClientConnection, expected| {
            assert!(client.pending_signature().is_none());
            assert!(matches!(
                client.provide_signature(&[0x33; 64]),
                Err(Error::InappropriateState)
            ));
            assert!(!client.is_handshake_complete());
            assert!(matches!(
                client.state,
                State::Closed(Closed {
                    completed: false, reason
                }) if reason == expected
            ));
            assert!(client.send_application_data(b"x").is_err());
        };

        // Fatal alert from the peer (handshake_failure).
        let mut client = suspended(b"sig-after-alert");
        client.read_tls(&[21, 3, 3, 0, 2, 2, 40]);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
        ));
        let _ = client.write_tls();
        check_dead(
            &mut client,
            CloseReason::PeerAlert(AlertDescription::HandshakeFailure),
        );
        assert!(client.write_tls().is_empty(), "nothing may be emitted");

        // Pre-completion close_notify.
        let mut client = suspended(b"sig-after-close");
        client.read_tls(&[21, 3, 3, 0, 2, 1, 0]);
        assert!(client.process_new_packets().is_err());
        let _ = client.write_tls();
        check_dead(
            &mut client,
            CloseReason::PeerAlert(AlertDescription::CloseNotify),
        );

        // A local protocol error (`fail()`): the peer sends a handshake
        // message while our flight is suspended.
        let mut client = suspended(b"sig-after-fail");
        client.read_tls(&[22, 3, 3, 0, 4, 20, 0, 0, 0]);
        assert!(matches!(
            client.process_new_packets(),
            Err(Error::UnexpectedMessage)
        ));
        let _ = client.write_tls(); // the fatal alert
        check_dead(&mut client, CloseReason::Failed);
        assert!(client.write_tls().is_empty(), "nothing may be emitted");

        // Control: while genuinely suspended, the signature is accepted.
        let mut client = suspended(b"sig-live");
        assert!(client.provide_signature(&[0x33; 64]).is_ok());
        assert!(client.is_handshake_complete());
    }

    /// A HelloRetryRequest cookie is echoed verbatim in CH2, so an
    /// oversized one used to make the ClientHello encoder overflow its
    /// `u16` extensions-block length and panic - a pre-auth remote crash.
    /// It must be rejected with `illegal_parameter` instead.
    #[test]
    fn client_rejects_oversized_hrr_cookie() {
        use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};

        let mut rng = HmacDrbg::<Sha256>::new(b"hrr-big-cookie", b"nonce", &[]);
        let mut client = ClientConnection::new(
            ClientConfig::new(RootCertStore::new()),
            host("example.com"),
            &mut rng,
        )
        .unwrap();
        let _ = client.write_tls();

        let mut cookie_body = alloc::vec![0xFDu8, 0xE8]; // opaque cookie<...>: 65000
        cookie_body.extend(core::iter::repeat_n(0x41u8, 65_000));
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: alloc::vec![],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType(0x002c), cookie_body),
            ],
        };
        let raw = hrr.encode();
        let mut c = ReadCursor::new(&raw);
        assert_eq!(c.u8().unwrap(), hs_type::SERVER_HELLO);
        let body = c.vec_u24().unwrap();
        assert!(matches!(
            client.on_server_hello(hs_type::SERVER_HELLO, body, &raw),
            Err(Error::IllegalParameter)
        ));

        // Control: a small cookie is still accepted and echoed.
        let mut rng2 = HmacDrbg::<Sha256>::new(b"hrr-ok-cookie", b"nonce", &[]);
        let mut client2 = ClientConnection::new(
            ClientConfig::new(RootCertStore::new()),
            host("example.com"),
            &mut rng2,
        )
        .unwrap();
        let _ = client2.write_tls();
        let hrr_ok = ServerHello {
            random: HRR_RANDOM,
            session_id: alloc::vec![],
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (
                    ExtensionType(0x002c),
                    alloc::vec![0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]
                ),
            ],
        };
        let raw_ok = hrr_ok.encode();
        let mut c2 = ReadCursor::new(&raw_ok);
        assert_eq!(c2.u8().unwrap(), hs_type::SERVER_HELLO);
        let body_ok = c2.vec_u24().unwrap();
        client2
            .on_server_hello(hs_type::SERVER_HELLO, body_ok, &raw_ok)
            .expect("a normal-sized cookie is processable");
    }

    /// Some servers send tickets to a client that asked for none (wolfSSL
    /// does). They are checked and dropped, whatever their size and however
    /// long they claim to last, and count as traffic without data.
    #[test]
    fn unasked_session_tickets_are_dropped() {
        let ticket = |len: usize, lifetime: u32| {
            crate::tls::codec::NewSessionTicket {
                ticket_lifetime: lifetime,
                ticket_age_add: 7,
                ticket_nonce: alloc::vec![0; 8],
                ticket: alloc::vec![0x5a; len],
                extensions: Vec::new(),
            }
            .encode()
        };
        let mut rng = HmacDrbg::<Sha256>::new(b"nst-unasked", b"nonce", &[]);
        let mut client =
            ClientConnection::new(ClientConfig::new(RootCertStore::new()), host("h"), &mut rng)
                .unwrap();
        let _ = client.write_tls();
        client.state = State::Connected;
        for (len, lifetime) in [(1, 0), (64, 3600), (60_000, u32::MAX)] {
            client
                .handle_handshake_for_test(&ticket(len, lifetime))
                .unwrap();
        }
        assert_eq!(
            client.handle_handshake_for_test(&ticket(0, 3600)),
            Err(Error::Decode)
        );
        let flood = (0..=crate::tls::limits::MAX_QUIET_MESSAGES)
            .find_map(|_| client.handle_handshake_for_test(&ticket(64, 3600)).err());
        assert_eq!(flood, Some(Error::PeerFlood));
    }
}
