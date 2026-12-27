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
use crate::tls::ReferenceName;
use crate::tls::SupportedCipherSuite;
use crate::tls::codec::extension as ext;
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, CipherSuite, ClientHello, Cursor,
    EncryptedExtensions, ExtensionType, Finished, InboundAlertPolicy, NamedGroup, Random,
    ServerHello, SignatureScheme, hs_type, read_handshake, validate_new_session_ticket,
};
use crate::tls::crypto::{
    KeySchedule, Secret, SuiteParams, TrafficSecret, Transcript, certificate_verify_content,
    lookup_suite, tls_exporter, verify_signature,
};
use crate::tls::plan::ClientPlan;
use crate::tls::{
    AlertDescription, Due, Error, ExtensionRule, FormRule, HandshakeField as Field,
    HandshakeMessage as Message, InternalFault, ProtocolFault as Fault, ProtocolVersion,
    SigningKey, VersionFault, Versions,
};
#[cfg(test)]
use crate::tls::{
    RootCertStore,
    crypto::{HashAlg, default_suites},
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(test)]
use straumr_crypto::ec::CurveId;
use straumr_crypto::rng::RngCore;

use crate::tls::crypto::kex::tls13::ClientExchange;

use crate::tls::limits::MAX_HRR_COOKIE_LEN;

/// Configuration for a TLS client.
///
/// `pub(crate)`: external users build a [`crate::tls::ClientConfig`], from which
/// [`crate::tls::Connection::client`] makes this one.
#[derive(Clone)]
pub(crate) struct ClientConfig {
    pub(crate) common: Arc<crate::tls::opts::ClientCommon>,
    /// What the hellos say. If it has TLS 1.2 as well, there is
    /// `ec_point_formats` and `extended_master_secret` in them, and on a 1.2
    /// ServerHello the engine signals a downgrade rather than erroring.
    pub(crate) plan: ClientPlan,
    /// Exercise future-version ClientHello values outside local policy.
    #[cfg(test)]
    pub test_wire_record_limit: Option<u16>,
}

impl ClientConfig {
    #[cfg(test)]
    pub fn trusting(roots: RootCertStore) -> Self {
        let common = crate::tls::opts::ClientCommon {
            roots,
            ..Default::default()
        };
        let plan = ClientPlan::of_defaults(&common, Versions::Tls13);
        Self::new(Arc::new(common), plan)
    }

    /// The same with TLS 1.2 beside it.
    #[cfg(test)]
    pub(crate) fn spanning(mut self) -> Self {
        self.plan = ClientPlan::of_defaults(&self.common, Versions::Both);
        self
    }
    pub(crate) fn new(common: Arc<crate::tls::opts::ClientCommon>, plan: ClientPlan) -> Self {
        ClientConfig {
            common,
            plan,
            #[cfg(test)]
            test_wire_record_limit: None,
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
enum State {
    // Advancing or closing drops every ephemeral key, including unused reservations.
    WaitServerHello(ClientExchange),
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    /// mTLS external-signing pause: we are waiting for the caller to supply the
    /// client `CertificateVerify` signature. Nothing of our flight has been
    /// emitted, our Certificate included.
    AwaitingCertVerifySignature,
    /// We said goodbye before the handshake was complete, and it never will be. What only
    /// served to complete it is gone. The keys of the record layer stay: that for the
    /// peer's records to hear how it ends, and ours because a record layer without one
    /// writes plaintext.
    Cancelled,
    Connected,
    Closed(Closed),
}

/// State stashed while the client mTLS flight is suspended awaiting an external
/// `CertificateVerify` signature (see [`SigningKey::External`]). Holds the bytes
/// to sign plus what is needed to complete the flight.
struct PendingClientFlight {
    /// Negotiated signature scheme for the client `CertificateVerify`.
    scheme: SignatureScheme,
    /// The signature input the caller signs.
    content: Vec<u8>,
    /// Our `Certificate` message, which `content` covers. It is neither sent nor in the
    /// transcript: a device can be asked to sign in order to refuse on its owner's
    /// behalf, and then the server is not to see who that is.
    certificate: Vec<u8>,
}

/// What the server's `CertificateRequest` has us do. Settled when that arrives, since its
/// list of algorithms can take most of 64 KiB and serves nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertificateAnswer {
    /// There was none.
    NotAsked,
    /// No certificate of ours is configured, or its key signs under nothing on the list. We
    /// say so with an empty `Certificate`.
    Without,
    /// Our `CertificateVerify` is under this, which is on the list as RFC 8446 §4.4.3
    /// requires.
    Under(SignatureScheme),
}

/// The offer and signing reservation handed to TLS 1.2. Only the first
/// ClientHello is in the transcript, with no hash selected yet.
pub(crate) struct SentHello {
    pub(super) transcript: Transcript,
    pub(super) random: Random,
    pub(super) suites: Vec<CipherSuite>,
    pub(super) groups: Vec<NamedGroup>,
    pub(super) schemes: Vec<SignatureScheme>,
    pub(super) extensions: Vec<ExtensionType>,
    pub(super) signing_seed: Option<crate::tls::crypto::sign::SigningSeed>,
}

/// A TLS 1.3 client connection.
pub struct ClientConnection {
    signing_seed: Option<crate::tls::crypto::sign::SigningSeed>,
    core: ConnectionCore,
    config: ClientConfig,
    server_name: Option<ReferenceName>,
    state: State,
    /// External mTLS signing continuation; `Some` while suspended awaiting the
    /// client `CertificateVerify` signature.
    pending_flight: Option<PendingClientFlight>,

    /// CH1 state retained for HelloRetryRequest replay (RFC 8446 §4.1.2):
    /// CH2 has the same client_random, suites and groups. Only its key shares
    /// are narrowed to the HRR-selected group.
    client_random: Random,
    offered_suites: Vec<CipherSuite>,
    offered_groups: Vec<NamedGroup>,
    /// The extensions of the last ClientHello sent, which are the ones the
    /// server may answer (RFC 8446 §4.2).
    offered_extensions: Vec<ExtensionType>,
    hrr: Option<HrrSelection>,
    /// The group of the server's `key_share`, once the ServerHello fixed it.
    negotiated_group: Option<NamedGroup>,

    /// Fixed by the ServerHello.
    suite: Option<SuiteParams>,
    /// What the server's Finished is checked with and the application secrets come from.
    /// Set by the ServerHello and dropped by that Finished.
    hs: Option<Box<HandshakeKeys>>,
    /// `client_handshake_traffic_secret`, set with `hs` and dropped by our Finished.
    client_hs_secret: Option<Box<TrafficSecret>>,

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

    /// mTLS: what to answer behind the server's Finished.
    certificate_answer: CertificateAnswer,
    /// The body of the `CertificateRequest`, of which only one list is of use here.
    #[cfg(test)]
    pub(crate) certificate_request: Vec<u8>,

    /// When `true`, our ClientHello offered TLS 1.2 alongside 1.3, so a 1.2
    /// ServerHello triggers a downgrade (see `downgrade_to_tls12`) rather than
    /// `VersionFault::Tls13NotSelected`.
    offer_tls12: bool,
    /// Set in `on_server_hello` when the server selected TLS 1.2 and we had
    /// offered it: the version-spanning client front-end then hands the
    /// already-sent ClientHello to a TLS 1.2 engine. No alert is emitted and no
    /// state advances.
    downgrade_to_tls12: bool,
}

impl ClientConnection {
    /// The negotiated cipher suite's wire identifier (e.g. `0x1301` for
    /// `TLS_AES_128_GCM_SHA256`), available once the `ServerHello` has been
    /// processed.
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.suite.map(|s| s.id)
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
    #[cfg(test)]
    pub fn peer_stapled_crl(&self) -> Option<&[u8]> {
        self.peer_stapled_crl.as_deref()
    }

    /// The key-exchange group of the server's `key_share`, once the
    /// ServerHello has been processed.
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.negotiated_group
    }

    pub(crate) fn retry_request(&self) -> Option<crate::tls::RetryRequest> {
        use crate::tls::{NamedGroup, RetryRequest};
        let group = self.hrr?.group.and_then(NamedGroup::from_wire);
        Some(group.map_or(RetryRequest::Cookie, RetryRequest::Group))
    }

    /// `true` once a HelloRetryRequest has been processed (RFC 8446 §4.1.4).
    pub fn hello_retry_request_seen(&self) -> bool {
        self.hrr.is_some()
    }

    /// Number of post-handshake `KeyUpdate` messages received from the server.
    pub fn peer_key_updates(&self) -> u64 {
        self.core.traffic().map_or(0, TrafficSecrets::received)
    }

    /// Number of `KeyUpdate` messages this client has sent (explicit
    /// [`request_key_update`](Self::request_key_update) calls and the
    /// automatic pre-limit rekeys alike).
    pub fn sent_key_updates(&self) -> u64 {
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

    #[cfg(test)]
    pub(crate) fn client_handshake_traffic_secret(&self) -> Option<&TrafficSecret> {
        self.client_hs_secret.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn server_handshake_traffic_secret(&self) -> Option<&TrafficSecret> {
        self.hs.as_ref().map(|h| &h.server_secret)
    }

    /// TLS 1.3 application-layer Exporter (RFC 8446 §7.5 / RFC 5705).
    /// Derives `out.len()` bytes from the `exporter_master_secret` under
    /// `(label, context)`. Returns `Err(InappropriateState)` before the
    /// handshake completes.
    pub fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        // The exporter secret is there once the server's Finished is verified.
        // Our own flight can still wait for a signature then; exporting would
        // hand out keying material bound to a handshake that may still fail.
        if !self.is_handshake_complete() {
            return Err(Error::InappropriateState);
        }
        let ems = self
            .exporter_secret
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        tls_exporter(ems, label, context, out)
    }
}

/// The key schedule and `server_handshake_traffic_secret`. RFC 8446 §7.1 has a secret
/// erased once everything that comes from it was derived: the master secret would give the
/// first application keys back, which key updates are there to prevent. Kept in a box and
/// used where it is, since a secret that is moved away stays behind as well.
struct HandshakeKeys {
    ks: KeySchedule,
    server_secret: TrafficSecret,
}

impl ClientConnection {
    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// Reserve entropy for every group in the offer, including possible retries.
    pub fn new<R: RngCore + straumr_crypto::rng::CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let suites = config.plan.wire_suites();
        let groups = crate::tls::groups::wire(&config.plan.groups);
        let shares = crate::tls::groups::wire(&config.plan.shares);
        Self::new_with_offer_inner(config, server_name, rng, &suites, &groups, &shares)
    }

    /// Offers `groups` and shares a key for each.
    #[cfg(test)]
    pub(crate) fn new_with_offer<R: RngCore + straumr_crypto::rng::CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Self {
        Self::new_with_offer_inner(config, server_name, rng, suites, groups, groups)
            .expect("ClientConnection::new_with_offer: could not build ClientHello")
    }

    /// Like [`new_with_offer`] but only includes `key_share` entries for the
    /// groups listed in `share_groups` (a subset of `groups`). Lets a test
    /// drive a deployment where the client advertises more groups in
    /// `supported_groups` than it ships shares for - the configuration HRR
    /// exists to fix.
    #[cfg(test)]
    pub(crate) fn new_with_offer_partial_shares<R: RngCore + straumr_crypto::rng::CryptoRng>(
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

    fn new_with_offer_inner<R: RngCore + straumr_crypto::rng::CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_groups: &[NamedGroup],
    ) -> Result<Self, Error> {
        let exchange = ClientExchange::new(groups, share_groups, rng)?;
        // Whether this ClientHello also offers TLS 1.2 (set by the
        // version-spanning client front-end via `config.plan.versions`).
        // Captured before `config` is moved into the struct below.
        let offer_tls12 = config.plan.versions != Versions::Tls13;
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
            state: State::WaitServerHello(exchange),
            pending_flight: None,
            client_random: random,
            offered_suites: suites.to_vec(),
            offered_groups: groups.to_vec(),
            offered_extensions: Vec::new(),
            hrr: None,
            negotiated_group: None,

            suite: None,
            hs: None,
            client_hs_secret: None,
            exporter_secret: None,
            cert_chain: None,
            peer_stapled_crl: None,
            peer_ocsp_responses: Vec::new(),
            peer_signature_scheme: None,
            alpn_negotiated: None,
            certificate_answer: CertificateAnswer::NotAsked,
            #[cfg(test)]
            certificate_request: Vec::new(),
            offer_tls12,
            downgrade_to_tls12: false,
        };
        let (hello, offered) = conn.build_client_hello(&[])?;
        conn.offered_extensions = offered;
        conn.core.emit_handshake(&hello);
        Ok(conn)
    }

    /// Rebuild the same offer on retry with the current shares and any cookie.
    fn build_client_hello(
        &self,
        extra_extensions: &[crate::tls::codec::RawExtension],
    ) -> Result<(Vec<u8>, Vec<ExtensionType>), Error> {
        let State::WaitServerHello(exchange) = &self.state else {
            return Err(Error::InappropriateState);
        };
        let offer_tls12 = self.offer_tls12;
        let mut extensions = alloc::vec![
            ext::supported_groups_list(&self.offered_groups),
            ext::signature_algorithms_list(&self.config.plan.schemes),
            if offer_tls12 {
                // Offer both 1.3 and 1.2 so a 1.2-only server can negotiate.
                ext::client_supported_versions_with_tls12()
            } else {
                ext::client_supported_versions()
            },
            exchange.extension(),
        ];
        let chain = ext::certificate_schemes(&self.config.plan.certificate_schemes);
        extensions.extend(chain);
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
        // RFC 6066 §8: opt into OCSP stapling. The server staples only if it has a
        // response provisioned, and on
        // TLS 1.3 the staple rides in the leaf `CertificateEntry`'s per-cert
        // `status_request` extension (RFC 8446 §4.4.2.1).
        if self.config.common.requests_ocsp() {
            extensions.push(ext::status_request_ocsp());
        }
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
            legacy_version: ProtocolVersion::TLSv1_2.as_u16(),
            random: self.client_random,
            // Empty: nothing resumes, and the rest of the middlebox
            // compatibility mode (RFC 8446 §D.4) is not offered.
            session_id: Vec::new(),
            cipher_suites: self.offered_suites.clone(),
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

    #[cfg(feature = "ureq")]
    pub(crate) fn input_drained(&self) -> bool {
        self.core.io.input_drained()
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

    pub(crate) fn downgrade_requested(&self) -> bool {
        self.downgrade_to_tls12
    }

    /// Take the original offer once, only after a TLS 1.2 selection. A retry
    /// commits us to TLS 1.3 before it can rewrite the transcript.
    pub(crate) fn take_downgrade(&mut self) -> Option<SentHello> {
        if !self.downgrade_requested() {
            return None;
        }
        self.downgrade_to_tls12 = false;
        Some(SentHello {
            transcript: core::mem::replace(&mut self.core.transcript, Transcript::new()),
            random: self.client_random,
            suites: core::mem::take(&mut self.offered_suites),
            groups: core::mem::take(&mut self.offered_groups),
            schemes: core::mem::take(&mut self.config.plan.schemes),
            extensions: core::mem::take(&mut self.offered_extensions),
            signing_seed: self.signing_seed.take(),
        })
    }

    pub(crate) fn queued_close_notify(&self) -> bool {
        self.core.sent_close_notify()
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
    /// Fails with `TlsLimit::WriteKeyRecords` if the write side hit the per-key
    /// record-sequence cap and the record could not be protected - the bytes
    /// were NOT transmitted. The automatic `KeyUpdate` normally rekeys long
    /// before that point (see `ConnectionCore::send_application_data`).
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if !matches!(self.state, State::Connected) {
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
        let mut out = Vec::new();
        self.take_received_into(&mut out);
        out
    }

    /// [`take_received_plaintext`](Self::take_received_plaintext) appending
    /// to `out`; returns the count. Into an empty `out` the buffers trade
    /// places, so nothing allocates.
    ///
    /// A server can send data right behind its Finished. It is kept back until
    /// the handshake has completed, for which a signature of ours can be missing.
    pub fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        if !self.is_handshake_complete() {
            return 0;
        }
        self.core.take_received_into(out)
    }

    /// Queues a `close_notify`.
    pub fn send_close_notify(&mut self) -> Result<(), Error> {
        if let Err(error) = self.core.send_close_notify() {
            self.close(CloseReason::Failed);
            return Err(error);
        }
        // The rest of a flight that waits for a signature could not follow it.
        self.pending_flight = None;
        if self.is_handshaking() {
            // Drops the ephemeral keys, if they are still there.
            self.state = State::Cancelled;
            self.hs = None;
            self.client_hs_secret = None;
            self.exporter_secret = None;
            self.signing_seed = None;
            self.core.forget_unused_write_secret();
        }
        if self.core.received_close_notify() {
            self.close(CloseReason::Graceful);
        }
        Ok(())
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

    /// Parks the engine in [`State::Closed`] for good. The secrets go with the
    /// engine, which a connection drops when it fails. A suspended mTLS flight
    /// (`pending_flight`) is dropped at once: left in place, a later
    /// [`provide_signature`](Self::provide_signature) would emit
    /// CertificateVerify + Finished, install the application keys and mark
    /// the handshake complete on a connection that had already failed.
    fn close(&mut self, reason: CloseReason) {
        let completed = self.is_handshake_complete();
        if !matches!(self.state, State::Closed(_)) {
            self.state = State::Closed(Closed { reason, completed });
        }
        self.pending_flight = None;
    }

    fn dispatch_handshake(&mut self, msg: &[u8]) -> Result<(), Error> {
        let (msg_type, body) = read_handshake(msg)?;

        match self.state {
            State::WaitServerHello(_) => self.on_server_hello(msg_type, body, msg),
            State::WaitEncryptedExtensions => self.on_encrypted_extensions(msg_type, body, msg),
            State::WaitCertificate => self.on_certificate(msg_type, body, msg),
            State::WaitCertificateVerify => self.on_certificate_verify(msg_type, body, msg),
            State::WaitFinished => self.on_finished(msg_type, body, msg),
            // The server does not know that we wait for our own signature, or have
            // given up doing so, and is past its Finished. Before that nothing gets
            // here behind our goodbye.
            State::AwaitingCertVerifySignature | State::Cancelled | State::Connected => {
                self.on_post_handshake(msg_type, body)
            }
            State::Closed(_) => Err(Fault::AfterEnd(Message::of(msg_type)).into()),
        }
    }

    /// Handles the messages behind the server's Finished (RFC 8446 §4.6).
    ///
    /// * `NewSessionTicket` (type 4) is checked and dropped. This client asks
    ///   for none, but some servers send them all the same, and nothing here
    ///   resumes a session. A client that does not is to ignore them (RFC 9846
    ///   §4.7.1), also one that comes before our own Finished.
    /// * `KeyUpdate` (type 24) rolls the read key forward and, if requested,
    ///   the write key plus an outgoing reply (`update_not_requested`).
    /// * Anything else fails with `unexpected_message`.
    fn on_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        match msg_type {
            hs_type::NEW_SESSION_TICKET => validate_new_session_ticket(body),
            hs_type::KEY_UPDATE => self.core.receive_key_update(body),
            _ => Err(Fault::AfterFinished(Message::of(msg_type)).into()),
        }
    }

    /// Rolls the write side forward immediately, and requests a key update from
    /// the peer unless an earlier request is unanswered.
    ///
    /// Returns `Err(InappropriateState)` if called before the handshake
    /// completes.
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        if !matches!(self.state, State::Connected) {
            return Err(Error::InappropriateState);
        }
        self.core.request_key_update()
    }

    #[cfg(test)]
    pub(super) fn emit_key_update_for_test(&mut self) -> Result<(), Error> {
        self.core.emit_key_update_for_test()
    }

    fn on_server_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::SERVER_HELLO {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::ServerHello).into());
        }
        let sh = ServerHello::decode(body)?;
        if is_hello_retry_request(&sh.random) {
            self.core
                .require_handshake_boundary(Message::HelloRetryRequest)?;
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
        if tail == crate::tls::codec::DOWNGRADE_SENTINEL_TLS12
            || tail == crate::tls::codec::DOWNGRADE_SENTINEL_TLS11_OR_BELOW
        {
            return Err(Fault::DowngradeSentinel.into());
        }

        // Version branch (RFC 8446 §4.2.1): a TLS 1.3 ServerHello carries
        // `supported_versions = 1.3`, and no other value may be in there. Its
        // absence means the server selected TLS 1.2. If we offered 1.2 (`offer_tls12`) and the
        // sentinel was absent (checked above), this is a genuine 1.2-only
        // server - flag a downgrade and return WITHOUT touching the transcript
        // or emitting anything, so the version-spanning front-end can hand our
        // already-sent ClientHello to a TLS 1.2 engine. Without `offer_tls12`
        // (pinned 1.3) a non-1.3 selection is unacceptable.
        if !selects_tls13(&sh, Message::ServerHello)? {
            // RFC 8446 §4.1.4: the server "MUST NOT change" its selected
            // version between the HelloRetryRequest and the ServerHello -
            // the HRR's `supported_versions` already committed it to TLS
            // 1.3, so a TLS 1.2 ServerHello after it is a downgrade, not a
            // legitimate 1.2 selection. Refuse it here rather than letting
            // the version-spanning front-end hand the connection to the
            // 1.2 engine.
            if self.hrr.is_some() {
                return Err(Fault::VersionAfterRetry.into());
            }
            if self.offer_tls12 {
                self.downgrade_to_tls12 = true;
                return Ok(());
            }
            return Err(VersionFault::Tls13NotSelected.into());
        }

        self.check_responses(&sh.extensions, Message::ServerHello)?;

        // RFC 8446 §4.1.3: the ServerHello MUST echo `legacy_session_id` from
        // the ClientHello verbatim. This client offers an empty one; any other
        // echo means the server did not faithfully reflect what we offered -
        // abort with illegal_parameter (also applied on the HRR path below).
        if !sh.session_id.is_empty() {
            return Err(Fault::SessionIdEcho(Message::ServerHello).into());
        }

        // RFC 8446 §4.1.3: the server MUST select a cipher_suite the client
        // offered in this ClientHello. Reject any other suite with
        // illegal_parameter (mirrors the HRR path's offered-suite check).
        if !self.offered_suites.contains(&sh.cipher_suite) {
            return Err(Fault::UnofferedSuite(Message::ServerHello).into());
        }
        // RFC 8446 §4.1.4: a ServerHello following a HelloRetryRequest MUST
        // carry the same cipher_suite the HRR selected - the HRR pinned the
        // transcript hash to that suite, so a switch here is a protocol
        // violation even if the new suite was offered.
        if let Some(hrr_suite) = self.hrr.map(|h| h.suite)
            && sh.cipher_suite != hrr_suite
        {
            return Err(Fault::SuiteAfterRetry.into());
        }
        let suite =
            lookup_suite(sh.cipher_suite).ok_or(Fault::SuiteOfTls12(Message::ServerHello))?;

        // Switch the transcript to the negotiated hash.
        self.core.transcript.set_alg(suite.hash);

        // The server's key share is the only key exchange there is: without
        // one, RFC 8446 §9.2 calls for `missing_extension`.
        let ks_ext =
            ext::find(&sh.extensions, ExtensionType::KEY_SHARE).ok_or(Fault::Extension(
                Message::ServerHello,
                ExtensionType::KEY_SHARE,
                ExtensionRule::Missing,
            ))?;
        let (group, server_pub) = ext::parse_server_key_share(ks_ext)?;
        // Only keys in the last ClientHello can complete the exchange.
        let State::WaitServerHello(exchange) = &self.state else {
            return Err(Error::InappropriateState);
        };
        let shared = exchange.agree(group, &server_pub)?;
        self.negotiated_group = Some(group);
        self.state = State::WaitEncryptedExtensions;

        let mut ks = KeySchedule::new(suite.id);
        ks.enter_handshake(&shared);

        self.core.transcript.update(raw);
        let th = self.core.transcript.current_hash()?;
        let chts = ks.client_handshake_traffic_secret(&th);
        let shts = ks.server_handshake_traffic_secret(&th);

        if let Some(key_logger) = self.config.common.key_log.as_ref() {
            key_logger.log_handshake_secrets(&self.client_random, chts.as_slice(), shts.as_slice());
        }

        self.core
            .install_handshake_read(Message::ServerHello, shts.crypter(), None)?;
        self.core.set_write(chts.crypter());
        self.core.emit_ccs(); // middlebox compatibility

        self.suite = Some(suite);
        self.client_hs_secret = Some(Box::new(chts));
        self.hs = Some(Box::new(HandshakeKeys {
            ks,
            server_secret: shts,
        }));
        Ok(())
    }

    /// Whether every one of these extensions answers our last hello and has a
    /// place in `message`.
    fn check_responses(
        &self,
        extensions: &[crate::tls::codec::RawExtension],
        message: Message,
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
        const THIS: Message = Message::HelloRetryRequest;
        // Only one HRR per handshake (RFC §4.1.4: the client MUST abort with
        // unexpected_message if a second one arrives).
        if self.hrr.is_some() {
            return Err(Fault::Repeated(THIS).into());
        }

        self.check_responses(&hrr.extensions, THIS)?;

        // RFC 8446 §4.1.4: like the real ServerHello, the HRR MUST echo
        // `legacy_session_id` from the ClientHello verbatim; anything else
        // means the server did not faithfully reflect what we offered -
        // abort with illegal_parameter (mirrors the §4.1.3 check on the
        // real-ServerHello path).
        if !hrr.session_id.is_empty() {
            return Err(Fault::SessionIdEcho(THIS).into());
        }

        // The HRR's cipher_suite must be one we offered.
        if !self.offered_suites.contains(&hrr.cipher_suite) {
            return Err(Fault::UnofferedSuite(THIS).into());
        }
        let suite = lookup_suite(hrr.cipher_suite).ok_or(Fault::SuiteOfTls12(THIS))?;

        if !selects_tls13(hrr, THIS)? {
            return Err(VersionFault::RetryWithoutVersion.into());
        }

        // The HRR carries either a `key_share(selected_group)` or a `cookie`
        // (or both). The selected group, if present, must be in our offer.
        let selected_group = ext::find(&hrr.extensions, ExtensionType::KEY_SHARE)
            .map(ext::parse_hrr_key_share)
            .transpose()?;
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
            MAX_HRR_COOKIE_LEN.check(body.len())?;
            let place = THIS.extension(ExtensionType::COOKIE);
            let mut c = Cursor::new(body);
            if c.vec_u16(place)?.is_empty() {
                return Err(place.breaks(FormRule::Empty));
            }
            c.end(place)?;
        }
        if selected_group.is_none() && cookie_ext.is_none() {
            return Err(Fault::EmptyRetry.into());
        }

        let State::WaitServerHello(exchange) = &mut self.state else {
            return Err(Error::InappropriateState);
        };
        exchange.retry(selected_group)?;

        // Pin the negotiated hash so the transcript helpers below can
        // run (HRR is the first message after CH1 where we know it).
        self.core.transcript.set_alg(suite.hash);
        // RFC 8446 §4.4.1: replace ClientHello1 with its synthetic message_hash.
        self.core.transcript.replace_with_message_hash()?;
        self.core.transcript.update(raw);

        let extras: alloc::vec::Vec<crate::tls::codec::RawExtension> =
            cookie_ext.into_iter().collect();

        let (ch2_wire, offered) = self.build_client_hello(&extras)?;
        self.core.emit_handshake(&ch2_wire);
        self.offered_extensions = offered;
        self.hrr = Some(HrrSelection {
            suite: hrr.cipher_suite,
            group: selected_group,
        });
        // Stay in WaitServerHello for the real ServerHello.
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn holds_ephemeral_keys(&self) -> bool {
        matches!(self.state, State::WaitServerHello(_))
    }

    #[cfg(test)]
    pub(crate) fn holds_key_schedule(&self) -> bool {
        self.hs.is_some()
    }

    #[cfg(test)]
    pub(crate) fn holds_handshake_secrets(&self) -> bool {
        self.hs.is_some() || self.client_hs_secret.is_some() || self.signing_seed.is_some()
    }

    fn on_encrypted_extensions(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        const THIS: Message = Message::EncryptedExtensions;
        if msg_type != hs_type::ENCRYPTED_EXTENSIONS {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::EncryptedExtensions).into());
        }
        let EncryptedExtensions(extensions) = EncryptedExtensions::decode(body)?;
        self.check_responses(&extensions, THIS)?;
        let mut alpn = None;
        for (ty, ext_body) in &extensions {
            match *ty {
                // RFC 6066 §3: the acknowledgement is empty.
                ExtensionType::SERVER_NAME => {
                    ext::check_empty(ext_body, THIS, *ty)?;
                }
                // The server's own groups are for a later connection (RFC 8446
                // §4.2.7), which we do not use them for.
                ExtensionType::SUPPORTED_GROUPS => {
                    ext::parse_supported_groups(ext_body, THIS)?;
                }
                ExtensionType::ALPN => {
                    alpn = Some(super::common::check_alpn(
                        ext_body,
                        &self.config.common.alpn_protocols,
                        THIS,
                    )?);
                }
                ExtensionType::RECORD_SIZE_LIMIT => {
                    let limit = ext::parse_record_size_limit(ext_body, THIS)?;
                    self.core.set_peer_record_size_limit(limit);
                    self.core.confirm_record_limit(
                        self.config
                            .common
                            .record_size_limit
                            .ok_or(Error::Internal(InternalFault::MissingRecordSizeLimit))?,
                    )?;
                }
                // `check_responses` lets no other through.
                _ => return Err(Error::Internal(InternalFault::UnreadExtension)),
            }
        }

        self.alpn_negotiated = alpn;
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
            if self.certificate_answer != CertificateAnswer::NotAsked {
                return Err(Fault::Repeated(Message::CertificateRequest).into());
            }
            let cr = super::peer::parse_certificate_request_13(body)?;
            let identity = self.config.common.identity.as_deref();
            self.certificate_answer = identity
                .and_then(|identity| {
                    identity.negotiate(ProtocolVersion::TLSv1_3, &cr.signature_algorithms)
                })
                .map_or(CertificateAnswer::Without, CertificateAnswer::Under);
            #[cfg(test)]
            self.certificate_request.extend_from_slice(body);
            self.core.transcript.update(raw);
            // Stay in WaitCertificate - Certificate is the next message.
            return Ok(());
        }
        // Nor a `CompressedCertificate` (RFC 8879): we never offer it.
        if msg_type != hs_type::CERTIFICATE {
            let due = if self.certificate_answer == CertificateAnswer::NotAsked {
                Due::CertificateOrRequest
            } else {
                Due::Certificate
            };
            return Err(Fault::OutOfTurn(Message::of(msg_type), due).into());
        }
        let entries = super::peer::certificate_list(
            body,
            CertificateFormat::Tls13Server,
            straumr_diagnostics::TlsRole::Client,
        )?;
        // RFC 8446 §4.4.2.4: an empty list from a server is `decode_error`.
        if entries.len() == 0 {
            let list = Message::Certificate.field(Field::Certificates);
            return Err(list.breaks(FormRule::Empty));
        }
        // Staples are kept as they came, with the certificate they came with:
        // only `judge_server` knows whether and against what they are judged.
        let mut stapled_crl: Option<Vec<u8>> = None;
        let mut stapled_ocsp: Vec<Option<Vec<u8>>> = Vec::with_capacity(entries.len());
        for (index, extensions) in entries.extensions().enumerate() {
            self.check_responses(extensions, Message::Certificate)?;
            let mut ocsp = None;
            for (ty, data) in extensions {
                match *ty {
                    // RFC 8446 §4.4.2.1 allows an OCSP response on every
                    // certificate.
                    ExtensionType::STATUS_REQUEST => {
                        let whole = Message::Certificate.extension(*ty);
                        ocsp = Some(ext::parse_certificate_status(data, whole)?);
                    }
                    ExtensionType::STAPLED_CRL if index == 0 => {
                        stapled_crl = Some(data.clone());
                    }
                    ExtensionType::STAPLED_CRL => return Err(Fault::CrlAboveLeaf.into()),
                    // `check_responses` lets no other through.
                    _ => return Err(Error::Internal(InternalFault::UnreadExtension)),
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
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::CertificateVerify).into());
        }
        let CertificateVerify { scheme, signature } = CertificateVerify::decode(body)?;

        // RFC 8446 §4.4.3: the rsa_pkcs1_* schemes MUST NOT appear in
        // `CertificateVerify` (they are reserved for legacy chain signatures
        // in `signature_algorithms_cert` only). Reject before any
        // verification work.
        if scheme.is_rsa_pkcs1() {
            return Err(Fault::Pkcs1Signature.into());
        }
        // RFC 8446 §4.4.3: "The receiver of a CertificateVerify message MUST
        // verify that the signature algorithm was one offered in
        // `signature_algorithms`." A scheme we never advertised is a
        // protocol violation - reject it before any verification work.
        if !self.config.plan.schemes.contains(&scheme) {
            return Err(Fault::UnofferedScheme(Message::CertificateVerify).into());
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

        let th = self.core.transcript.current_hash()?;
        let content = certificate_verify_content(true, th.as_slice());
        verify_signature(
            ProtocolVersion::TLSv1_3,
            Message::CertificateVerify,
            scheme,
            &leaf_key,
            &content,
            signature,
            &self.config.common.signature_policy,
        )?;
        self.peer_signature_scheme = Some(scheme);
        self.core.transcript.update(raw);
        self.state = State::WaitFinished;
        Ok(())
    }

    fn on_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::Finished).into());
        }
        // A failure here ends the connection, and nothing after this needs them.
        let mut hs = self.hs.take().ok_or(Error::InappropriateState)?;

        // Verify the server Finished over Hash(CH..CertificateVerify).
        // RFC 8446 §4.4.4: an incorrect Finished MUST terminate the
        // connection with `decrypt_error`.
        let th = self.core.transcript.current_hash()?;
        hs.server_secret.verify_finished(&th, body)?;
        self.core.transcript.update(raw);
        // The next record has another key, so the Finished must have ended this
        // one. Asked here, before anybody is told the secrets that follow.
        self.core.require_handshake_boundary(Message::Finished)?;

        // Derive the application traffic secrets over Hash(CH..server
        // Finished).
        let (cats, sats, ems) = {
            let ks = &mut hs.ks;
            ks.enter_master();
            let th_app = self.core.transcript.current_hash()?;
            let cats = ks.client_application_traffic_secret(&th_app);
            let sats = ks.server_application_traffic_secret(&th_app);
            let ems = ks.exporter_master_secret(&th_app);
            (cats, sats, ems)
        };
        drop(hs);
        if let Some(key_logger) = self.config.common.key_log.as_ref() {
            key_logger.log_application_secrets(
                &self.client_random,
                cats.as_slice(),
                sats.as_slice(),
                ems.as_slice(),
            );
        }
        self.exporter_secret = Some(ems);

        // The server writes under its application key from here on, whether or
        // not our own flight has to wait. The handshake's negotiated inbound
        // limit is carried across the key change.
        let inbound_limit = self.core.record_size_limits().1;
        let read = sats.crypter();
        let traffic = TrafficSecrets::before_our_finished(sats, cats);
        self.core
            .install_application(read, inbound_limit, traffic)?;

        let scheme = match self.certificate_answer {
            CertificateAnswer::NotAsked => return self.finish_client_flight(),
            // The empty one goes out without a CertificateVerify, and the
            // server's policy decides (RFC 8446 §4.4.2).
            CertificateAnswer::Without => {
                self.core.emit_handshake(&certificate_message(&[]));
                return self.finish_client_flight();
            }
            CertificateAnswer::Under(scheme) => scheme,
        };
        let identity = self.config.common.identity.as_deref();
        let identity = identity.ok_or(Error::InappropriateState)?;
        // Built and hashed, but not sent before there is a signature.
        let certificate = certificate_message(identity.chain());
        let th = self.core.transcript.hash_with(&certificate)?;
        let flight = PendingClientFlight {
            scheme,
            content: certificate_verify_content(false, th.as_slice()),
            certificate,
        };
        if matches!(identity.key, SigningKey::External { .. }) {
            self.pending_flight = Some(flight);
            self.state = State::AwaitingCertVerifySignature;
            return Ok(());
        }
        // What randomness this takes was reserved with the first hello.
        let signature = crate::tls::crypto::sign::sign_client_certificate_verify(
            &identity.key,
            scheme,
            &flight.content,
            self.signing_seed.take(),
            ProtocolVersion::TLSv1_3,
        )?;
        self.finish_signed_flight(&flight, &signature)
    }

    /// The only place where our certificate is sent: with the signature that goes with it.
    fn finish_signed_flight(
        &mut self,
        flight: &PendingClientFlight,
        signature: &[u8],
    ) -> Result<(), Error> {
        self.core.emit_handshake(&flight.certificate);
        let msg = CertificateVerify {
            scheme: flight.scheme,
            signature,
        }
        .encode();
        self.core.emit_handshake(&msg);
        self.finish_client_flight()
    }

    /// The end of every client flight: the client `Finished`, and our 1-RTT
    /// application key.
    fn finish_client_flight(&mut self) -> Result<(), Error> {
        let chts = self
            .client_hs_secret
            .take()
            .ok_or(Error::InappropriateState)?;
        let th_for_cfin = self.core.transcript.current_hash()?;
        let verify_data = chts.finished_verify_data(&th_for_cfin);
        let finished = Finished(verify_data.as_slice()).encode();
        self.core.emit_handshake(&finished);

        // The flight - CertificateVerify, Finished - must be queued before
        // the handshake may count as complete.
        self.core.check_write_error()?;
        // No further transcript hash is needed, so stop buffering handshake
        // bytes: post-handshake `KeyUpdate` traffic must not grow the heap for
        // the life of the connection.
        self.core.transcript.seal();
        self.core.open_application_write()?;
        // Unused if the server asked for no certificate.
        self.signing_seed = None;
        self.state = State::Connected;
        Ok(())
    }

    /// The signature that the flight waits for. If it is by the key of our leaf, the
    /// certificate, the signature and the rest of the flight go out.
    ///
    /// Only valid while the flight is actually suspended
    /// ([`State::AwaitingCertVerifySignature`]); in any other state -
    /// notably after a fatal error or alert closed the connection - it is
    /// [`Error::InappropriateState`] and emits nothing.
    pub(crate) fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        // Nothing follows our own close_notify, the rest of a flight
        // included.
        if !matches!(self.state, State::AwaitingCertVerifySignature)
            || self.core.sent_close_notify()
        {
            return Err(Error::InappropriateState);
        }
        let flight = self
            .pending_flight
            .take()
            .ok_or(Error::InappropriateState)?;
        let identity = self.config.common.identity.as_deref();
        identity
            .ok_or(Error::InappropriateState)?
            .check_own_signature(flight.scheme, &flight.content, signature)?;
        self.core.hold_replies();
        self.finish_signed_flight(&flight, signature)
    }

    /// Test hook: what a suspended flight begins with, for a server that is to be forged
    /// the rest.
    #[cfg(test)]
    pub(crate) fn unsent_certificate_for_test(&self) -> Option<&[u8]> {
        self.pending_flight.as_ref().map(|pf| &pf.certificate[..])
    }

    /// If the client flight is suspended awaiting an external signature, returns
    /// the IANA scheme code point and the bytes to sign.
    pub(crate) fn pending_signature(&self) -> Option<(SignatureScheme, Vec<u8>)> {
        self.pending_flight
            .as_ref()
            .map(|pf| (pf.scheme, pf.content.clone()))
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

    /// As long as the server can still choose TLS 1.2, an alert that would end that
    /// ends this. A HelloRetryRequest commits the server to TLS 1.3 as a ServerHello does.
    fn alert_policy(&self) -> InboundAlertPolicy {
        if self.offer_tls12 && self.suite.is_none() && self.hrr.is_none() {
            InboundAlertPolicy::Unversioned
        } else {
            InboundAlertPolicy::Tls13
        }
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

/// Whether a ServerHello or HelloRetryRequest selects TLS 1.3. It does so in
/// `supported_versions`, where any other version is `illegal_parameter` (RFC
/// 8446 §4.2.1): a hello that selects TLS 1.2 has no such extension.
fn selects_tls13(hello: &ServerHello, message: Message) -> Result<bool, Error> {
    match ext::find(&hello.extensions, ExtensionType::SUPPORTED_VERSIONS) {
        None => Ok(false),
        Some(body) => match ext::parse_selected_version(body, message)? {
            ProtocolVersion::TLSv1_3 => Ok(true),
            _ => Err(Fault::SelectedVersion(message).into()),
        },
    }
}

/// Our `Certificate`: `chain`, or the empty one that says there is none.
fn certificate_message(chain: &[Vec<u8>]) -> Vec<u8> {
    CertificateList::encode(chain, CertificateFormat::Tls13Client, |_| Vec::new())
}

#[cfg(test)]
mod tests;
