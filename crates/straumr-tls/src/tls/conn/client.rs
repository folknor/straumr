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
    KeySchedule, Secret, SuiteParams, Transcript, certificate_verify_content, finished_verify_data,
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
    client_hs_secret: Option<Box<Secret>>,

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
    pub fn client_handshake_traffic_secret(&self) -> Option<Vec<u8>> {
        self.client_hs_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
    }

    #[cfg(test)]
    pub fn server_handshake_traffic_secret(&self) -> Option<Vec<u8>> {
        self.hs
            .as_ref()
            .map(|h| h.server_secret.as_slice().to_vec())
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
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        tls_exporter(suite.hash, ems, label, context, out)
    }
}

/// The key schedule and `server_handshake_traffic_secret`. RFC 8446 §7.1 has a secret
/// erased once everything that comes from it was derived: the master secret would give the
/// first application keys back, which key updates are there to prevent. Kept in a box and
/// used where it is, since a secret that is moved away stays behind as well.
struct HandshakeKeys {
    ks: KeySchedule,
    server_secret: Secret,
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

        let mut ks = KeySchedule::new(suite.hash);
        ks.enter_handshake(shared.as_slice());

        self.core.transcript.update(raw);
        let th = self.core.transcript.current_hash()?;
        let chts = ks.client_handshake_traffic_secret(th.as_slice());
        let shts = ks.server_handshake_traffic_secret(th.as_slice());

        if let Some(key_logger) = self.config.common.key_log.as_ref() {
            key_logger.log_handshake_secrets(&self.client_random, chts.as_slice(), shts.as_slice());
        }

        self.core
            .install_handshake_read(Message::ServerHello, suite.crypter(&shts), None)?;
        self.core.set_write(suite.crypter(&chts));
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
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let shts = &hs.server_secret;

        // Verify the server Finished over Hash(CH..CertificateVerify).
        // RFC 8446 §4.4.4: an incorrect Finished MUST terminate the
        // connection with `decrypt_error`.
        let th = self.core.transcript.current_hash()?;
        crate::tls::crypto::verify_finished(suite.hash, shts, th.as_slice(), body)?;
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
            let cats = ks.client_application_traffic_secret(th_app.as_slice());
            let sats = ks.server_application_traffic_secret(th_app.as_slice());
            let ems = ks.exporter_master_secret(th_app.as_slice());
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
        let read = suite.crypter(&sats);
        let traffic = TrafficSecrets::before_our_finished(suite, sats, cats);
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
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        let chts = self
            .client_hs_secret
            .take()
            .ok_or(Error::InappropriateState)?;
        let th_for_cfin = self.core.transcript.current_hash()?;
        let verify_data = finished_verify_data(suite.hash, &chts, th_for_cfin.as_slice());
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
mod tests {
    use super::*;
    use crate::tls::codec::{with_len_u16, with_len_u24};

    use crate::tls::ContentType;
    use crate::tls::codec::{ClientHello, ExtensionType, read_record};
    use crate::tls::conn::{host, loopback};
    use ExtensionRule::{Misplaced, Missing, Twice, Unasked};

    fn extension(message: Message, ty: ExtensionType, rule: ExtensionRule) -> Error {
        Fault::Extension(message, ty, rule).into()
    }

    impl ClientConnection {
        fn receive_hello(&mut self, raw: &[u8]) -> Result<(), Error> {
            let (kind, body) = read_handshake(raw)?;
            assert_eq!((kind, raw.len()), (hs_type::SERVER_HELLO, 4 + body.len()));
            self.on_server_hello(kind, body, raw)
        }

        fn receive_ee(&mut self, raw: &[u8]) -> Result<(), Error> {
            let (kind, body) = read_handshake(raw)?;
            assert_eq!(raw.len(), 4 + body.len());
            self.on_encrypted_extensions(kind, body, raw)
        }
    }

    #[test]
    fn downgrade_moves_the_original_transcript_and_wire_offer_once() {
        let mut rng = crate::test_util::drbg(b"handoff", b"nonce");
        let config = ClientConfig::trusting(RootCertStore::new()).spanning();
        let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
        assert!(client.take_downgrade().is_none());
        let original = client.core.transcript.buffered_bytes().as_ptr();
        let out = client.write_tls();
        let wire = read_record(&out).unwrap().unwrap().fragment;
        let (kind, body) = read_handshake(wire).unwrap();
        assert_eq!(kind, hs_type::CLIENT_HELLO);
        assert_eq!(wire.len(), 4 + body.len());
        let ch = ClientHello::decode(body).unwrap();

        let raw = ServerHello {
            random: [0x11; 32],
            session_id: Vec::new(),
            cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            extensions: Vec::new(),
        }
        .encode();
        let (kind, body) = read_handshake(&raw).unwrap();
        client.on_server_hello(kind, body, &raw).unwrap();
        let hello = client.take_downgrade().unwrap();
        assert!(client.take_downgrade().is_none());
        assert_eq!(hello.transcript.buffered_bytes().as_ptr(), original);
        assert_eq!(hello.transcript.buffered_bytes(), wire);
        assert_eq!(hello.random, ch.random);
        assert_eq!(hello.suites, ch.cipher_suites);
        let find = |ty| ext::find(&ch.extensions, ty).unwrap();
        assert_eq!(
            hello.groups,
            ext::parse_supported_groups(
                find(ExtensionType::SUPPORTED_GROUPS),
                Message::ClientHello
            )
            .unwrap()
        );
        let schemes = ExtensionType::SIGNATURE_ALGORITHMS;
        assert_eq!(
            hello.schemes,
            ext::parse_signature_algorithms(find(schemes), Message::ClientHello.extension(schemes))
                .unwrap()
        );
        assert!(
            hello
                .extensions
                .iter()
                .copied()
                .eq(ch.extensions.iter().map(|(ty, _)| *ty))
        );

        use crate::tls::conn::{ClientConfig12, ClientConnection12};
        let mut hello = hello;
        hello
            .extensions
            .retain(|ty| *ty != ExtensionType::EXTENDED_MASTER_SECRET);
        let result = ClientConnection12::adopt_sent_client_hello(
            ClientConfig12::trusting(RootCertStore::new()),
            host("example.com"),
            hello,
            &mut rng,
        );
        assert_eq!(
            result.err(),
            Some(Error::Internal(crate::tls::InternalFault::MissingEmsOffer))
        );
    }

    #[test]
    fn tls12_suite_in_a_tls13_answer_is_the_peers_choice() {
        for (random, message) in [
            ([0x11; 32], Message::ServerHello),
            (crate::tls::codec::HRR_RANDOM, Message::HelloRetryRequest),
        ] {
            let mut rng = crate::test_util::drbg(b"mixed", b"nonce");
            let config = ClientConfig::trusting(RootCertStore::new()).spanning();
            let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
            let cipher_suite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
            assert!(client.offered_suites.contains(&cipher_suite));
            let raw = ServerHello {
                random,
                session_id: Vec::new(),
                cipher_suite,
                extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 4])],
            }
            .encode();
            let (kind, body) = read_handshake(&raw).unwrap();
            assert_eq!(
                client.on_server_hello(kind, body, &raw),
                Err(Fault::SuiteOfTls12(message).into())
            );
        }
    }

    /// Of two things that are wrong with a hello of the server, and which one is told. A
    /// HelloRetryRequest is checked in another order than a ServerHello.
    #[test]
    fn the_first_fault_of_a_server_hello_is_told() {
        use crate::tls::codec::{DOWNGRADE_SENTINEL_TLS12, HRR_RANDOM};
        const SH: Message = Message::ServerHello;
        const HRR: Message = Message::HelloRetryRequest;
        const VERSIONS: ExtensionType = ExtensionType::SUPPORTED_VERSIONS;
        let new = CipherSuite::AES_128_GCM_SHA256;
        let old = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        let plain = [0x11; 32];
        let mut marked = plain;
        marked[24..].copy_from_slice(&DOWNGRADE_SENTINEL_TLS12);
        let right = || (VERSIONS, alloc::vec![3, 4]);
        let cut = || (VERSIONS, alloc::vec![3]);
        let short = |message: Message, ty| message.extension(ty).breaks(FormRule::Short);
        let downgrade = || Fault::DowngradeSentinel.into();
        for (random, suite, extensions, expected, code) in [
            // Not even a selection of TLS 1.3 makes up for the mark.
            (marked, new, alloc::vec![right()], downgrade(), 47),
            (marked, new, alloc::vec![cut()], downgrade(), 47),
            (plain, old, alloc::vec![cut()], short(SH, VERSIONS), 50),
            (
                HRR_RANDOM,
                old,
                alloc::vec![cut()],
                Fault::SuiteOfTls12(HRR).into(),
                40,
            ),
            (
                HRR_RANDOM,
                old,
                Vec::new(),
                Fault::SuiteOfTls12(HRR).into(),
                40,
            ),
            (
                HRR_RANDOM,
                new,
                alloc::vec![
                    right(),
                    (ExtensionType::COOKIE, alloc::vec![0; 8193]),
                    (ExtensionType::KEY_SHARE, alloc::vec![0]),
                ],
                short(HRR, ExtensionType::KEY_SHARE),
                50,
            ),
        ] {
            let mut rng = crate::test_util::drbg(b"two-faults", b"nonce");
            let config = ClientConfig::trusting(RootCertStore::new()).spanning();
            let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
            let raw = ServerHello {
                random,
                session_id: Vec::new(),
                cipher_suite: suite,
                extensions,
            }
            .encode();
            let error = client.receive_hello(&raw).unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(error.alert().as_u8(), code);
        }
    }

    #[test]
    fn client_hello_is_well_formed() {
        let mut rng = crate::test_util::drbg(b"p8-client", b"nonce");
        let config = ClientConfig::trusting(RootCertStore::new());
        let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
        assert!(client.is_handshaking());

        let out = client.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        assert_eq!(rec.len, out.len());

        let (kind, body) = read_handshake(rec.fragment).unwrap();
        assert_eq!(kind, hs_type::CLIENT_HELLO);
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
        // X25519 and P-256 are offered but not shared.
        let sg = ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap();
        assert_eq!(
            ext::parse_supported_groups(sg, Message::ClientHello).unwrap(),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::SECP384R1,
                NamedGroup::X25519,
                NamedGroup::SECP256R1
            ]
        );
        let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
        let shares = ext::parse_client_key_shares(ks).unwrap();
        let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(
            share_groups,
            [NamedGroup::X25519MLKEM768, NamedGroup::SECP384R1]
        );
    }

    /// Neither hello asks for tickets or offers a PSK, and the one for both
    /// versions leaves out the `session_ticket` of TLS 1.2 as well.
    #[test]
    fn client_hellos_ask_for_no_tickets() {
        for offer_tls12 in [false, true] {
            let mut config = ClientConfig::trusting(RootCertStore::new());
            if offer_tls12 {
                config = config.spanning();
            }
            let mut rng = crate::test_util::drbg(b"ch-no-tickets", b"nonce");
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
        let mut rng = crate::test_util::drbg(b"p8-client-2", b"nonce");
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
            host("h"),
            &mut rng,
        )
        .unwrap();
        let _ = client.write_tls();
        // A handshake record claiming to be a (truncated) ServerHello.
        client.read_tls(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]);
        let version = Message::ServerHello.field(Field::LegacyVersion);
        assert_eq!(
            client.process_new_packets(),
            Err(version.breaks(FormRule::Short))
        );
    }

    // RFC 8446 §4.1.3: the ServerHello MUST echo the ClientHello's
    // `legacy_session_id`. This client always offers an empty session id, so a
    // ServerHello that echoes a non-empty one is a protocol violation and must
    // abort with illegal_parameter (fail-closed hardening).
    #[test]
    fn rejects_server_hello_with_nonempty_session_id_echo() {
        let mut rng = crate::test_util::drbg(b"sh-sid-echo", b"nonce");
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
            host("h"),
            &mut rng,
        )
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
        assert_eq!(
            client.receive_hello(&raw),
            Err(Fault::SessionIdEcho(Message::ServerHello).into())
        );
    }

    #[test]
    fn alpn_is_unsettled_when_encrypted_extensions_are_refused() {
        let mut rng = crate::test_util::drbg(b"alpn13", b"nonce");
        let mut config = ClientConfig::trusting(RootCertStore::new());
        config.options().alpn_protocols.push(b"h2".to_vec());
        let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS];
        with_len_u24(&mut raw, |body| {
            with_len_u16(body, |extensions| {
                // ALPN selects h2, but the SNI acknowledgement must be empty.
                for (ty, bytes) in [
                    ext::alpn_protocols(&[b"h2"]),
                    (ExtensionType::SERVER_NAME, alloc::vec![0]),
                ] {
                    extensions.extend_from_slice(&ty.0.to_be_bytes());
                    with_len_u16(extensions, |out| out.extend_from_slice(&bytes));
                }
            });
        });
        let name = Message::EncryptedExtensions.extension(ExtensionType::SERVER_NAME);
        assert_eq!(
            client.receive_ee(&raw),
            Err(name.breaks(FormRule::NotEmpty))
        );
        assert_eq!(client.alpn_protocol(), None);
    }

    // RFC 8446 §4.2: a TLS 1.3 handshake message must not contain two
    // extensions with the same type. The EE walker rejects duplicates
    // with `illegal_parameter`.
    #[test]
    fn client_rejects_duplicate_ee_extension() {
        let mut rng = crate::test_util::drbg(b"h1-ee-dup", b"nonce");
        let mut config = ClientConfig::trusting(RootCertStore::new());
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

        assert_eq!(
            client.receive_ee(&raw),
            Err(extension(
                Message::EncryptedExtensions,
                ExtensionType::ALPN,
                Twice
            ))
        );
    }

    /// RFC 8446 §4.3.1: EncryptedExtensions is exactly one
    /// extensions vector; bytes after it are a malformed message.
    #[test]
    fn client_rejects_trailing_bytes_after_ee_extensions() {
        let mut rng = crate::test_util::drbg(b"ee-trailing", b"nonce");
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
            host("h"),
            &mut rng,
        )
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
        let whole = Message::EncryptedExtensions.field(Field::Body);
        assert_eq!(
            client.receive_ee(&raw),
            Err(whole.breaks(FormRule::Trailing))
        );
        // Control: the same message without the stray byte parses.
        let raw_ok = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0x00, 0x00, 0x02, 0x00, 0x00];
        client.receive_ee(&raw_ok).unwrap();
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
        impl crate::tls::WallClock for Stopped {
            fn unix(&self) -> Option<core::time::Duration> {
                None
            }
        }
        let verify_body = |time: Option<crate::x509::Time>, clock: bool, body: &[u8]| {
            let mut config = ClientConfig::trusting(roots());
            config.options().verification_time = time;
            if !clock {
                config.options().clock = alloc::sync::Arc::new(Stopped);
            }
            let mut rng = crate::test_util::drbg(b"no-clock-13", b"nonce");
            let mut client = ClientConnection::new(config, loopback(), &mut rng).unwrap();
            client.core.transcript.set_alg(HashAlg::Sha256);
            client.cert_chain = crate::tls::CertChain::new(alloc::vec![der.clone()]);
            client.state = State::WaitCertificateVerify;
            let mut raw = alloc::vec![hs_type::CERTIFICATE_VERIFY, 0];
            raw.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            raw.extend_from_slice(body);
            client.on_certificate_verify(hs_type::CERTIFICATE_VERIFY, body, &raw)
        };
        // CertificateVerify { ecdsa_secp256r1_sha256, 256 zero bytes }:
        // a scheme that cannot match the RSA leaf, so a chain that
        // passes surfaces as `SchemeKey`.
        let misfit = [&[4, 3, 1, 0][..], &[0; 256]].concat();
        let unfit = Err(Fault::SchemeKey(Message::CertificateVerify).into());
        let verify_with = |time, clock| verify_body(time, clock, &misfit);
        let verify = |time| verify_with(time, true);
        let pinned = Some(crate::x509::Time::utc(2025, 6, 1, 0, 0, 0));
        let with_time = verify(pinned);
        assert_eq!(with_time, unfit);

        let no_time = verify(None);

        assert_eq!(no_time, unfit);

        // No pinned time and a clock with no reading: refused before any
        // certificate check, with an error that does not blame the peer.
        assert_eq!(
            verify_with(None, false).err(),
            Some(Error::NoVerificationTime)
        );
        assert_eq!(verify_with(pinned, false), unfit);

        // The vector of the signature belongs to the message, and what is in it does not.
        let length = straumr_crypto::rsa::Error::InvalidLength;
        let invalid = Error::PeerSignatureInvalid(crate::x509::Error::Rsa(length));
        let form = |field, rule| Message::CertificateVerify.field(field).breaks(rule);
        for (vector, expected, alert) in [
            (&[0, 0][..], invalid.clone(), 51),
            (&[0, 1, 0], invalid, 51),
            (&[0, 1], form(Field::Signature, FormRule::Short), 50),
            (&[0, 0, 1], form(Field::Body, FormRule::Trailing), 50),
        ] {
            let body = [&[8, 4], vector].concat();
            let error = verify_body(pinned, true, &body).unwrap_err();
            assert_eq!(error, expected, "{vector:?}");
            assert_eq!(error.alert().as_u8(), alert);
        }
    }

    /// The manual EncryptedExtensions walk caps the extension count at
    /// `MAX_EXTENSIONS` so its linear duplicate scan cannot be driven
    /// quadratic by an attacker stuffing tens of thousands of (distinct,
    /// otherwise-ignored) extensions into the EE body. The over-limit case
    /// is rejected as our limit; exactly `MAX_EXTENSIONS` is fine.
    #[test]
    fn client_caps_ee_extension_count() {
        let most = crate::tls::limits::MAX_EXTENSIONS.max();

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
        // `unsupported_extension`, not the cap's error.
        let mut rng = crate::test_util::drbg(b"h1-ee-cap-ok", b"nonce");
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
            host("h"),
            &mut rng,
        )
        .unwrap();
        let err = client.receive_ee(&ee_with_n_exts(most)).unwrap_err();
        assert_eq!(
            err,
            extension(Message::EncryptedExtensions, ExtensionType(0x1a1a), Unasked),
            "exactly MAX_EXTENSIONS must pass the cap"
        );

        // One more crosses the ceiling.
        let mut rng2 = crate::test_util::drbg(b"h1-ee-cap-bad", b"nonce");
        let mut client2 = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
            host("h"),
            &mut rng2,
        )
        .unwrap();
        let err = client2.receive_ee(&ee_with_n_exts(most + 1)).unwrap_err();
        assert_eq!(err, Error::Limit(crate::tls::TlsLimit::Extensions));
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
        let unasked = || extension(Message::Certificate, ExtensionType::STAPLED_CRL, Unasked);
        for (asked, at, expected) in [
            (true, None, Ok(None)),
            (true, Some(0), Ok(Some(&[0xaa][..]))),
            (true, Some(1), Err(Fault::CrlAboveLeaf.into())),
            (false, None, Ok(None)),
            (false, Some(0), Err(unasked())),
            (false, Some(1), Err(unasked())),
        ] {
            let mut rng = crate::test_util::drbg(b"crl-placement", b"nonce");
            let config = ClientConfig::trusting(RootCertStore::new())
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
        const CUT_OCSP_UNKNOWN: Entry<'_> = &[
            (ExtensionType::STATUS_REQUEST, &[1, 0, 0, 2, 0xaa]),
            (GREASE, &[]),
        ];
        const NO_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[2, 0, 0, 1, 0xaa])];
        const SCT: Entry<'_> = &[(SIGNED_CERTIFICATE_TIMESTAMP, &[0, 0])];
        const UNKNOWN: Entry<'_> = &[(GREASE, &[])];
        const ALPN: Entry<'_> = &[(ExtensionType::ALPN, &[0, 3, 2, b'h', b'2'])];
        const COOKIE: Entry<'_> = &[(ExtensionType::COOKIE, &[0, 1, 1])];
        const KEY_SHARE: Entry<'_> = &[(ExtensionType::KEY_SHARE, &[0, 29])];
        const VERSIONS: Entry<'_> = &[(ExtensionType::SUPPORTED_VERSIONS, &[3, 4])];
        let unasked = |ty| Err(extension(Message::Certificate, ty, Unasked));
        let misplaced = |ty| Err(extension(Message::Certificate, ty, Misplaced));
        let form = |field, rule| Err(Message::Certificate.field(field).breaks(rule));
        let foreign = || Err(Fault::StatusType(Message::Certificate).into());
        let cases: &[Case<'_>] = &[
            (&[], form(Field::Certificates, FormRule::Empty)),
            (&[PLAIN, PLAIN], Ok(&[None, None])),
            (&[OCSP, OTHER_OCSP], Ok(&[Some(0xaa), Some(0xbb)])),
            (&[PLAIN, OTHER_OCSP], Ok(&[None, Some(0xbb)])),
            (&[CUT_OCSP], form(Field::StatusResponse, FormRule::Short)),
            (
                &[PLAIN, CUT_OCSP],
                form(Field::StatusResponse, FormRule::Short),
            ),
            (
                &[PLAIN, EMPTY_OCSP],
                form(Field::StatusResponse, FormRule::Empty),
            ),
            (&[NO_OCSP], foreign()),
            (&[PLAIN, NO_OCSP], foreign()),
            (&[SCT], unasked(SIGNED_CERTIFICATE_TIMESTAMP)),
            (&[OCSP, SCT], unasked(SIGNED_CERTIFICATE_TIMESTAMP)),
            (&[UNKNOWN], unasked(GREASE)),
            (&[PLAIN, UNKNOWN], unasked(GREASE)),
            // Whether all of an entry may be there comes before what is in any.
            (&[CUT_OCSP_UNKNOWN], unasked(GREASE)),
            (&[ALPN], unasked(ExtensionType::ALPN)),
            // It has no place there either.
            (&[COOKIE], unasked(ExtensionType::COOKIE)),
            (&[KEY_SHARE], misplaced(ExtensionType::KEY_SHARE)),
            (
                &[PLAIN, VERSIONS],
                misplaced(ExtensionType::SUPPORTED_VERSIONS),
            ),
        ];
        for (index, (entries, expected)) in cases.iter().enumerate() {
            let mut rng = crate::test_util::drbg(b"certificate-extensions", b"nonce");
            // Without a CA to trust it would not ask for OCSP responses.
            let config = ClientConfig::trusting(RootCertStore::new())
                .configure(|opts| opts.chain_status = crate::tls::config::ChainStatus::Unchecked);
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
            Err(Message::NewSessionTicket
                .extension(ExtensionType::EARLY_DATA)
                .breaks(FormRule::Length))
        );
        let in_request = |ty| Err(extension(Message::CertificateRequest, ty, Misplaced));
        let in_ticket = |ty| Err(extension(Message::NewSessionTicket, ty, Misplaced));
        for ty in [GREASE, ExtensionType::STAPLED_CRL] {
            assert_eq!(ticket(&[(ty, &[])]), Ok(()), "{ty:?}");
        }
        for ty in [
            ExtensionType::KEY_SHARE,
            ExtensionType::SERVER_NAME,
            ExtensionType::ALPN,
        ] {
            assert_eq!(requested(&[(ty, &[])]), in_request(ty));
            assert_eq!(ticket(&[(ty, &[])]), in_ticket(ty));
        }
        assert_eq!(requested(&[early]), in_request(ExtensionType::EARLY_DATA));
        assert_eq!(
            ticket(&[(ExtensionType::STATUS_REQUEST, &[])]),
            in_ticket(ExtensionType::STATUS_REQUEST)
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
            let mut rng = crate::test_util::drbg(tag, b"nonce");
            let key =
                straumr_crypto::ec::BoxedEcdsaPrivateKey::try_generate(CurveId::P384, &mut rng)
                    .unwrap();
            let cc = EngineIdentity::with_ecdsa(alloc::vec![alloc::vec![0x30, 0x00]], key);
            let config = ClientConfig::trusting(RootCertStore::new())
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
            client.certificate_answer,
            CertificateAnswer::Under(SignatureScheme::ECDSA_SECP384R1_SHA384)
        );

        // Not offered: no usable scheme, so the Certificate will be empty.
        let mut client = client_with_p384(b"cr-unoffered");
        let raw = cr(Some(&[SignatureScheme::ECDSA_SECP256R1_SHA256.0]));
        client
            .on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw)
            .unwrap();
        assert_eq!(client.certificate_answer, CertificateAnswer::Without);

        // Nor without a certificate, and there is one request at most all the same.
        let mut rng = crate::test_util::drbg(b"cr-no-identity", b"nonce");
        let config = ClientConfig::trusting(RootCertStore::new());
        let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        client.state = State::WaitCertificate;
        let early = |due| Err(Fault::OutOfTurn(Message::Finished, due).into());
        assert_eq!(
            client.on_certificate(hs_type::FINISHED, &[], &[]),
            early(Due::CertificateOrRequest)
        );
        let mut request = || client.on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw);
        assert_eq!(request(), Ok(()));
        let again = Fault::Repeated(Message::CertificateRequest);
        assert_eq!(request(), Err(again.into()));
        assert_eq!(
            client.on_certificate(hs_type::FINISHED, &[], &[]),
            early(Due::Certificate)
        );
        assert_eq!(client.certificate_answer, CertificateAnswer::Without);

        // An external key picks its first scheme the server also offered.
        let mut rng = crate::test_util::drbg(b"cr-external", b"nonce");
        let cc = EngineIdentity::with_external(
            alloc::vec![alloc::vec![0x30, 0x00]],
            alloc::vec![
                SignatureScheme(0x0808),
                SignatureScheme::ECDSA_SECP384R1_SHA384
            ],
        );
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new())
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
            client.certificate_answer,
            CertificateAnswer::Under(SignatureScheme::ECDSA_SECP384R1_SHA384)
        );

        // No signature_algorithms at all: missing_extension.
        let mut client = client_with_p384(b"cr-missing");
        let raw = cr(None);
        assert_eq!(
            client.on_certificate(hs_type::CERTIFICATE_REQUEST, &raw[4..], &raw),
            Err(extension(
                Message::CertificateRequest,
                ExtensionType::SIGNATURE_ALGORITHMS,
                Missing
            ))
        );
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
            let mut rng = crate::test_util::drbg(tag, b"nonce");
            ClientConnection::new(
                ClientConfig::trusting(RootCertStore::new()),
                host("h"),
                &mut rng,
            )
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
        assert_eq!(
            client.receive_hello(&raw),
            Err(extension(
                Message::ServerHello,
                ExtensionType::ALPN,
                Unasked
            ))
        );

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
            client.receive_hello(&raw),
            Err(extension(
                Message::ServerHello,
                ExtensionType::PRE_SHARED_KEY,
                Unasked
            ))
        );

        // HelloRetryRequest carrying `pre_shared_key` (ServerHello-only).
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: Vec::new(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                ext::hrr_key_share(NamedGroup::X25519),
                (ExtensionType::PRE_SHARED_KEY, alloc::vec![0, 0]),
            ],
        };
        let raw = hrr.encode();
        let mut client = fresh(b"unsol-hrr");
        let _ = client.write_tls();
        assert_eq!(
            client.receive_hello(&raw),
            Err(extension(
                Message::HelloRetryRequest,
                ExtensionType::PRE_SHARED_KEY,
                Unasked
            ))
        );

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
            let err = client.receive_ee(&ee(&exts)).unwrap_err();
            let ty = ExtensionType(exts[0].0);
            assert_eq!(err, extension(Message::EncryptedExtensions, ty, Unasked));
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
            client.receive_hello(&raw),
            Err(extension(
                Message::ServerHello,
                ExtensionType::SUPPORTED_GROUPS,
                Misplaced
            ))
        );
        const EE: Message = Message::EncryptedExtensions;
        for (ty, body, expected) in [
            (
                ExtensionType::KEY_SHARE,
                alloc::vec![0u8, 29],
                extension(EE, ExtensionType::KEY_SHARE, Misplaced),
            ),
            (
                ExtensionType::SERVER_NAME,
                alloc::vec![0],
                EE.extension(ExtensionType::SERVER_NAME)
                    .breaks(FormRule::NotEmpty),
            ),
            (
                ExtensionType::SUPPORTED_GROUPS,
                alloc::vec![0, 3, 0, 29],
                EE.extension(ExtensionType::SUPPORTED_GROUPS)
                    .breaks(FormRule::Short),
            ),
        ] {
            let mut client = fresh(b"misplaced-ee");
            assert_eq!(
                client.receive_ee(&ee(&[(ty.0, body)])),
                Err(expected),
                "{ty:?}"
            );
        }
        // Whether all of them may be there comes before what is in any.
        let mut client = fresh(b"unsol-ee-order");
        let result = client.receive_ee(&ee(&[
            (ExtensionType::SERVER_NAME.0, alloc::vec![0]),
            (ExtensionType::EARLY_DATA.0, Vec::new()),
        ]));
        assert_eq!(
            result,
            Err(extension(EE, ExtensionType::EARLY_DATA, Unasked))
        );
        // Control: an offered extension (`supported_groups`) is accepted.
        let mut client = fresh(b"unsol-ee-ok");
        let _ = client.write_tls();
        client
            .receive_ee(&ee(&[(
                ExtensionType::SUPPORTED_GROUPS.0,
                ext::supported_groups_list(&[NamedGroup::X25519]).1,
            )]))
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
            let mut rng = crate::test_util::drbg(b"sni-ack-ip", b"nonce");
            let mut client = ClientConnection::new(
                ClientConfig::trusting(RootCertStore::new()),
                host(name),
                &mut rng,
            )
            .unwrap();
            let _ = client.write_tls();
            let res = client.receive_ee(&raw);
            if expect_ok {
                res.unwrap();
            } else {
                let expected = extension(
                    Message::EncryptedExtensions,
                    ExtensionType::SERVER_NAME,
                    Unasked,
                );
                assert_eq!(res, Err(expected), "{name}");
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
                let mut cfg = ClientConfig::trusting(RootCertStore::new());
                if offer_tls12 {
                    cfg = cfg.spanning();
                }
                let mut rng = crate::test_util::drbg(b"ch-sni-ip", b"nonce");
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

    const CLIENT_HANDSHAKE: [u8; 32] = [0x44; 32];
    const CLIENT_APPLICATION: [u8; 32] = [0x11; 32];
    const SERVER_APPLICATION: [u8; 32] = [0x22; 32];

    /// One direction of a peer that follows its key updates.
    struct Direction {
        secret: Secret,
        crypter: crate::tls::crypto::RecordCrypter,
    }
    impl Direction {
        fn new(secret: Secret) -> Self {
            let suite = lookup_suite(CipherSuite::AES_128_GCM_SHA256).unwrap();
            Self {
                crypter: suite.crypter(&secret),
                secret,
            }
        }
        fn step(&mut self) {
            *self = Self::new(crate::tls::crypto::next_traffic_secret(
                HashAlg::Sha256,
                &self.secret,
            ));
        }
        fn seal(&mut self, ct: ContentType, content: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            self.crypter.encrypt_into(ct, content, &mut out).unwrap();
            out
        }
        fn key_update(&mut self, ask: u8) -> Vec<u8> {
            let out = self.seal(ContentType::Handshake, &[24, 0, 0, 1, ask]);
            self.step();
            out
        }
        /// Takes one record off `wire`.
        fn open(&mut self, wire: &mut Vec<u8>) -> (ContentType, Vec<u8>) {
            let rec = read_record(wire).unwrap().unwrap();
            let mut record = rec.fragment.to_vec();
            let (ct, end) = self
                .crypter
                .decrypt_in_place(&rec.header, &mut record)
                .unwrap();
            drop(wire.drain(..rec.len));
            record.truncate(end);
            (ct, record)
        }
    }

    /// A client that waits for a signature, behind the Finished of a server.
    fn awaiting_signature(seed: &[u8]) -> (ClientConnection, Direction) {
        let mut rng = crate::test_util::drbg(seed, b"nonce");
        let scheme = SignatureScheme(0x0403);
        let own =
            crate::tls::opts::EngineIdentity::with_external(vec![vec![0x30, 0]], vec![scheme]);
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new())
                .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(own))),
            host("h"),
            &mut rng,
        )
        .unwrap();
        let _ = client.write_tls();
        // Just enough handshake state for `finish_client_flight` to run.
        client.core.transcript.set_alg(HashAlg::Sha256);
        let suite = lookup_suite(CipherSuite::AES_128_GCM_SHA256).unwrap();
        let server_secret = Secret::new(&[0x55; 32]);
        let core = &mut client.core;
        core.set_write(suite.crypter(&Secret::new(&CLIENT_HANDSHAKE)));
        core.install_handshake_read(Message::ServerHello, suite.crypter(&server_secret), None)
            .unwrap();
        let (sats, cats) = (
            Secret::new(&SERVER_APPLICATION),
            Secret::new(&CLIENT_APPLICATION),
        );
        core.install_application(
            suite.crypter(&sats),
            None,
            TrafficSecrets::before_our_finished(suite, sats, cats),
        )
        .unwrap();
        client.suite = Some(suite);
        client.client_hs_secret = Some(Box::new(Secret::new(&CLIENT_HANDSHAKE)));
        client.exporter_secret = Some(Secret::new(&[0x66; 32]));
        client.state = State::AwaitingCertVerifySignature;
        client.pending_flight = Some(PendingClientFlight {
            scheme,
            content: alloc::vec![0x20; 64],
            certificate: certificate_message(&[]),
        });
        assert!(client.pending_signature().is_some());
        let server = Direction::new(Secret::new(&SERVER_APPLICATION));
        (client, server)
    }

    /// A client parked in `AwaitingCertVerifySignature` (external mTLS
    /// signer) keeps the rest of its flight in `pending_flight`. A fatal error
    /// or alert used to close the connection but leave that flight in place, so
    /// a later `provide_signature` emitted CertificateVerify + Finished,
    /// installed application keys and reported the handshake complete on a
    /// dead connection. It must refuse and emit nothing.
    #[test]
    fn provide_signature_after_failure_does_not_resurrect_connection() {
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
            assert!(client.write_tls().is_empty(), "nothing may be emitted");
        };

        // A fatal alert of the peer, and a close_notify before completion. Data
        // that came before them is lost.
        for alert in [
            AlertDescription::HandshakeFailure,
            AlertDescription::CloseNotify,
        ] {
            let (mut client, mut server) = awaiting_signature(b"sig-after-alert");
            client.read_tls(&server.seal(ContentType::ApplicationData, b"early"));
            client.read_tls(&server.key_update(0));
            client.read_tls(&server.seal(ContentType::Alert, &[2, alert.as_u8()]));
            let error = client.process_new_packets().unwrap_err();
            assert_eq!(error, Error::AlertReceived(alert));
            check_dead(&mut client, CloseReason::PeerAlert(alert));
            assert!(client.take_received_plaintext().is_empty());
            assert_eq!(client.peer_key_updates(), 1);
        }

        // A local protocol error (`fail()`): the peer sends a message of the
        // handshake once more while our flight is suspended.
        let (mut client, mut server) = awaiting_signature(b"sig-after-fail");
        client.read_tls(&server.seal(ContentType::Handshake, &[20, 0, 0, 0]));
        assert_eq!(
            client.process_new_packets(),
            Err(Fault::AfterFinished(Message::Finished).into())
        );
        let _ = client.write_tls(); // the fatal alert
        check_dead(&mut client, CloseReason::Failed);

        // Control: while genuinely suspended, the signature is accepted. No key is known for
        // this identity, so nobody asks whose it is.
        let (mut client, _) = awaiting_signature(b"sig-live");
        assert!(client.provide_signature(&[0x33; 64]).is_ok());
        assert!(client.is_handshake_complete());
    }

    /// The server is past its Finished and uses its application keys, which it may update,
    /// while the client still waits for a signature. The two directions do not disturb each
    /// other, and nothing the server sent is seen before the handshake is complete.
    #[test]
    fn a_server_goes_on_while_the_client_waits_for_a_signature() {
        let waiting = || {
            let (mut client, mut server) = awaiting_signature(b"half-rtt");
            let before = client.pending_signature();
            client.read_tls(&server.seal(ContentType::ApplicationData, b"one "));
            client.read_tls(&server.key_update(1));
            client.read_tls(&server.seal(ContentType::ApplicationData, b"two "));
            // Half of another update.
            client.read_tls(&server.seal(ContentType::Handshake, &[24, 0]));
            client.process_new_packets().unwrap();
            assert_eq!(client.pending_signature(), before);
            assert!(client.take_received_plaintext().is_empty());
            for early in [
                client.send_application_data(b"x"),
                client.request_key_update(),
            ] {
                assert_eq!(early, Err(Error::InappropriateState));
            }
            assert!(client.write_tls().is_empty());
            (client, server)
        };

        let (mut client, mut server) = waiting();
        client.provide_signature(&[0x33; 64]).unwrap();
        assert!(client.client_hs_secret.is_none());
        let mut wire = client.write_tls();
        let mut handshake = Direction::new(Secret::new(&CLIENT_HANDSHAKE));
        for message in [11, 15, 20] {
            let (ct, body) = handshake.open(&mut wire);
            assert_eq!((ct, body[0]), (ContentType::Handshake, message));
        }
        // The answer that is owed is no part of the flight.
        assert!(wire.is_empty());
        assert_eq!(client.take_received_plaintext(), b"one two ");

        client.read_tls(&server.seal(ContentType::Handshake, &[0, 1, 0]));
        server.step();
        client.read_tls(&server.seal(ContentType::ApplicationData, b"three"));
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"three");
        assert_eq!(
            (client.peer_key_updates(), client.sent_key_updates()),
            (2, 0)
        );
        // Nor does what is received later call for it, but our own data does: one
        // answer, under the first application key.
        assert!(client.write_tls().is_empty());
        client.send_application_data(b"four").unwrap();
        let mut wire = client.write_tls();
        let mut ours = Direction::new(Secret::new(&CLIENT_APPLICATION));
        let answer = (ContentType::Handshake, vec![24, 0, 0, 1, 0]);
        assert_eq!(ours.open(&mut wire), answer);
        ours.step();
        let data = (ContentType::ApplicationData, b"four".to_vec());
        assert_eq!(ours.open(&mut wire), data);
        assert!(wire.is_empty());

        // Also if the first request is complete only behind our Finished.
        let (mut client, mut server) = awaiting_signature(b"straddling");
        let update = server.key_update(1);
        let (most, last) = update.split_at(update.len() - 1);
        client.read_tls(most);
        client.process_new_packets().unwrap();
        client.provide_signature(&[0x33; 64]).unwrap();
        client.write_tls();
        client.read_tls(last);
        client.process_new_packets().unwrap();
        assert_eq!(client.peer_key_updates(), 1);
        assert!(client.write_tls().is_empty());

        // Given up: one alert under the handshake key, and the data is not given out.
        let (mut client, _) = waiting();
        client.abort(AlertDescription::InternalError);
        let mut wire = client.write_tls();
        let mut handshake = Direction::new(Secret::new(&CLIENT_HANDSHAKE));
        let alert = (ContentType::Alert, vec![2, 80]);
        assert_eq!(handshake.open(&mut wire), alert);
        assert!(wire.is_empty() && client.take_received_plaintext().is_empty());

        // Closed: the client still follows the server as far as its last alert, and keeps
        // and answers nothing.
        let (mut client, mut server) = waiting();
        // As much as is kept for a reader. It must not hold up what follows.
        client.core.io.app_in = vec![0; crate::tls::limits::MAX_PENDING_PLAINTEXT.max()];
        client.send_close_notify().unwrap();
        let mut wire = client.write_tls();
        let mut handshake = Direction::new(Secret::new(&CLIENT_HANDSHAKE));
        let goodbye = (ContentType::Alert, vec![1, 0]);
        assert_eq!(handshake.open(&mut wire), goodbye);
        assert!(client.exporter_secret.is_none() && client.client_hs_secret.is_none());
        assert!(client.core.traffic().unwrap().write_secret().is_empty());
        client.read_tls(&server.seal(ContentType::Handshake, &[0, 1, 1]));
        server.step();
        client.read_tls(&server.seal(ContentType::ApplicationData, b"three"));
        client.process_new_packets().unwrap();
        assert!(client.core.io.app_in.is_empty());
        client.read_tls(&server.seal(ContentType::Alert, &[1, 0]));
        let error = client.process_new_packets().unwrap_err();
        assert_eq!(error, Error::AlertReceived(AlertDescription::CloseNotify));
        assert!(wire.is_empty() && client.write_tls().is_empty());
        assert!(client.take_received_plaintext().is_empty());
    }

    /// A HelloRetryRequest cookie is echoed verbatim in CH2, so an
    /// oversized one used to make the ClientHello encoder overflow its
    /// `u16` extensions-block length and panic - a pre-auth remote crash.
    /// It must be rejected with `illegal_parameter` instead, as our limit on the body
    /// of the extension, before that is read.
    #[test]
    fn client_rejects_oversized_hrr_cookie() {
        use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};

        let mut rng = crate::test_util::drbg(b"hrr-big-cookie", b"nonce");
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
            host("example.com"),
            &mut rng,
        )
        .unwrap();
        let _ = client.write_tls();

        // An `opaque cookie<..>` of 65000 bytes, and one that would be malformed. The body of
        // the last is at the limit, so its form is what is wrong with it.
        let over = Error::Limit(crate::tls::TlsLimit::RetryCookie);
        let empty = Message::HelloRetryRequest
            .extension(ExtensionType::COOKIE)
            .breaks(FormRule::Empty);
        for (length, len, expected) in [
            (65_000u16, 65_000, over.clone()),
            (0, 8191, over),
            (0, 8190, empty),
        ] {
            let mut cookie_body = length.to_be_bytes().to_vec();
            cookie_body.extend(core::iter::repeat_n(0x41u8, len));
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
            assert_eq!(client.receive_hello(&raw), Err(expected), "{len}");
        }

        // Control: a small cookie is still accepted and echoed.
        let mut rng2 = crate::test_util::drbg(b"hrr-ok-cookie", b"nonce");
        let mut client2 = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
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
        client2
            .receive_hello(&raw_ok)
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
        let mut rng = crate::test_util::drbg(b"nst-unasked", b"nonce");
        let mut client = ClientConnection::new(
            ClientConfig::trusting(RootCertStore::new()),
            host("h"),
            &mut rng,
        )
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
            Err(Message::NewSessionTicket
                .field(Field::Ticket)
                .breaks(FormRule::Empty))
        );
        // They are counted where the record layer delivers them.
        let mut record = Vec::new();
        crate::tls::codec::write_record(
            &mut record,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &ticket(64, 3600),
        )
        .unwrap();
        let most = crate::tls::limits::MAX_QUIET_MESSAGES.max();
        for _ in 0..most {
            client.read_tls(&record);
            client.process_new_packets().unwrap();
        }
        client.read_tls(&record);
        let flood = client.process_new_packets().err();
        assert_eq!(
            flood,
            Some(Error::Limit(crate::tls::TlsLimit::QuietMessages))
        );
    }
}
