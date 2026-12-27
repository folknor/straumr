//! TLS 1.2 server state machine (RFC 5246) - ECDHE-AEAD.
//!
//! [`ServerConnection12`] is the server-side mirror of
//! [`super::client12::ClientConnection12`]: it consumes a `ClientHello`, picks
//! a cipher suite and key-exchange group, emits the server flight
//! (`ServerHello`, `Certificate`, `ServerKeyExchange`, [`CertificateRequest`],
//! `ServerHelloDone`), then processes the client's `Certificate` /
//! `ClientKeyExchange` / [`CertificateVerify`] / `ChangeCipherSpec` /
//! `Finished` and emits its own `ChangeCipherSpec` + `Finished`.
//!
//! Supports mTLS (RFC 5246 §7.4.4 + §7.4.6 + §7.4.8) via
//! [`crate::tls::ServerConfigBuilder::client_auth`]. Every handshake is a full one:
//! a client's `session_ticket` extension is ignored, and its session id is
//! never echoed.
//!
//! # Record layer
//!
//! Records go through [`Records12`], shared with the TLS 1.2 client; the
//! alert and close rules run in [`record12::drive`].

use super::common::{CloseReason, Closed};
use crate::tls::SigningKey;
use crate::tls::SupportedCipherSuite;
use crate::tls::crypto::kex::ecdhe::{Curve, EcdheKey};
#[cfg(test)]
use crate::tls::crypto::sign::LeafRsaForm;
use crate::tls::crypto::{SigKind, SuiteParams};
#[cfg(test)]
use crate::tls::limits::MAX_HANDSHAKE_REASSEMBLY;

#[cfg(test)]
use straumr_crypto::ec::EcdsaPrivateKey;

use crate::tls::codec::extension as ext;
use crate::tls::codec::offer::{DecodedHello, OfferedHello};
use straumr_crypto::rng::RngCore;
#[cfg(test)]
use straumr_crypto::rsa::RsaPrivateKey;

use crate::tls::codec::handshake12::{
    CertificateRequest12, ClientKeyExchange, ServerHelloDone, ServerKeyExchange, signed_message,
};
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, CipherSuite, ExtensionType, Finished,
    NamedGroup, Random, ServerHello, SignatureScheme, hs_type, read_handshake,
};
use crate::tls::crypto::Transcript;
use crate::tls::crypto::aead12::RecordCrypter12;

use crate::tls::crypto::prf::{
    ExporterInput, Label, extended_master_secret, finished_verify_data, master_secret,
    tls12_exporter,
};

use super::record12::{self, Engine12, Hello12, Inbound, Records12, Session12, VersionRule};

use crate::tls::crypto::verify_signature;
use crate::tls::plan::{CertificateRequestPlan, ServerPlan};
use crate::tls::{
    Alert, AlertDescription, ContentType, Due, Error, HandshakeMessage as Message, Negotiated,
    ProtocolFault as Fault, ProtocolVersion,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;

/// Configuration for a TLS 1.2 server connection.
///
/// Parallels [`super::server::ServerConfig`], including mTLS via
/// [`crate::tls::ServerConfigBuilder::client_auth`]. The server key is RSA or ECDSA.
pub(crate) struct ServerConfig12 {
    pub(crate) common: Arc<crate::tls::opts::ServerCommon>,
    /// Certificate chain (leaf first) presented to the peer.
    identity: Arc<crate::tls::opts::EngineIdentity>,
    /// Whether the *deployment* supports TLS 1.3 (i.e. this 1.2 engine is the
    /// downgrade target of a version-spanning server, not a pinned `max=1.2`
    /// server). Per RFC 8446 §4.1.3 ONLY a 1.3-capable server sets the
    /// `DOWNGRD\x01` sentinel in `server_random`; a pure 1.2 server must NOT,
    /// or 1.3-capable clients abort with `illegal_parameter`.
    pub(crate) supports_tls13: bool,
    /// Supported suites in server preference order, resolved once at configuration.
    pub(crate) cipher_suites: Vec<SuiteParams>,
    /// The groups accepted, best first, as its plan has them.
    pub(crate) groups: Vec<NamedGroup>,
    /// What is asked of a client that has to authenticate.
    pub(crate) request: CertificateRequestPlan,
}

impl ServerConfig12 {
    #[cfg(test)]
    pub(crate) fn from_key(cert_chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        let identity = crate::tls::opts::EngineIdentity::from_key(
            crate::tls::CertChain::new(cert_chain).unwrap(),
            key,
        );
        let plan = ServerPlan::of_defaults(crate::tls::Versions::Tls12);
        Self::new(Arc::default(), Arc::new(identity), &plan)
    }

    /// The groups and suites are those of the `plan` and never a default: a server whose
    /// policy is narrower would accept what that leaves out.
    pub(crate) fn new(
        common: Arc<crate::tls::opts::ServerCommon>,
        identity: Arc<crate::tls::opts::EngineIdentity>,
        plan: &ServerPlan,
    ) -> Self {
        ServerConfig12 {
            request: CertificateRequestPlan::new(
                ProtocolVersion::TLSv1_2,
                &common.signature_policy,
                &common.issuer_policy,
            ),
            common,
            identity,
            // The sentinel is about what the server could have done.
            supports_tls13: plan.versions != crate::tls::Versions::Tls12,

            cipher_suites: plan.suites(ProtocolVersion::TLSv1_2),
            groups: crate::tls::groups::wire12(&plan.groups),
        }
    }

    #[cfg(test)]
    /// Marks this 1.2 engine as the downgrade target of a 1.3-capable
    /// deployment (RFC 8446 §4.1.3 - see [`supports_tls13`](Self::supports_tls13)).
    pub(crate) fn with_supports_tls13(mut self, yes: bool) -> Self {
        self.supports_tls13 = yes;
        self
    }

    /// A configuration presenting `cert_chain` and signing with an RSA private
    /// `key` (RSA-PSS preferred, PKCS#1 v1.5 fallback).
    #[cfg(test)]
    pub fn with_rsa(cert_chain: Vec<Vec<u8>>, key: RsaPrivateKey) -> Self {
        Self::from_key(cert_chain, SigningKey::Rsa(key))
    }

    /// A configuration presenting `cert_chain` and signing with an ECDSA
    /// private `key` (scheme follows the curve).
    #[cfg(test)]
    pub fn with_ecdsa(cert_chain: Vec<Vec<u8>>, key: EcdsaPrivateKey) -> Self {
        Self::from_key(cert_chain, SigningKey::Ecdsa(key))
    }

    /// Which signature family the configured server key belongs to. Drives
    /// suite negotiation: an RSA key can only sign RSA suites, an ECDSA key
    /// only ECDSA suites.
    fn sig_kind(&self) -> Option<SigKind> {
        match &self.identity.key {
            SigningKey::Rsa(_) => Some(SigKind::Rsa),
            SigningKey::Ecdsa(_) => Some(SigKind::Ecdsa),
            SigningKey::MlDsa(_) | SigningKey::External { .. } => None,
        }
    }

    /// RFC 5246 §7.4.3 requires a pair from the client's signature_algorithms.
    fn signature_scheme(&self, offered: &[SignatureScheme]) -> Result<SignatureScheme, Error> {
        self.identity
            .negotiate(ProtocolVersion::TLSv1_2, offered)
            .ok_or(Error::NothingInCommon(Negotiated::SignatureScheme))
    }
}

/// The server handshake progress.
#[derive(PartialEq, Eq, Debug)]
enum State {
    WaitClientHello,
    /// mTLS only: after our `ServerHelloDone`, the client's first message
    /// MUST be `Certificate` (RFC 5246 §7.3).
    WaitClientCertificate,
    WaitClientKeyExchange,
    /// mTLS only: after `ClientKeyExchange`, expect `CertificateVerify` -
    /// but only if the client actually sent a non-empty `Certificate`.
    WaitClientCertVerify,
    /// We've processed CKE (+ CertVerify under mTLS) and are now expecting
    /// the client's CCS record followed by their encrypted Finished.
    WaitClientFinished,
    Connected,
    Closed(Closed),
}

/// A TLS 1.2 server connection.
pub struct ServerConnection12<R: RngCore + straumr_crypto::rng::CryptoRng> {
    config: alloc::sync::Arc<ServerConfig12>,
    rng: R,
    state: State,
    opening: Option<alloc::boxed::Box<DecodedHello>>,
    /// The record layer: buffers, both directions' keys, the CCS window and
    /// our close_notify flag.
    rec: Records12,
    declined_hello: bool,

    /// Buffered handshake transcript hash (RFC 5246 §7.4.9).
    transcript: Transcript,

    /// Set by our `ServerKeyExchange`, dropped once the master secret is derived.
    ephemeral: Option<EcdheKey>,
    /// Negotiated group (one of `ServerConfig12::groups`).
    group: Option<NamedGroup>,

    /// The suite and randoms (set on CH), then the master secret derived
    /// once CKE is processed.
    session: Session12,
    /// Negotiated ALPN, if any.
    alpn_negotiated: Option<Vec<u8>>,
    /// SNI host_name parsed from the ClientHello `server_name` extension
    /// (RFC 6066 §3); surfaced via [`peer_server_name`](Self::peer_server_name).
    peer_server_name: Option<alloc::string::String>,
    /// Whether the peer sent a `renegotiation_info` extension - drives whether
    /// we echo our own per RFC 5746 §3.6.
    peer_offered_reneg_info: bool,
    peer_formats: bool,
    /// Whether the peer sent a `record_size_limit` - drives whether we echo
    /// our own configured value.
    peer_offered_record_size_limit: bool,

    /// mTLS: the client's certificate chain (leaf first) after parsing its
    /// `Certificate` message. Empty if the client offered no cert.
    client_cert_chain: Option<crate::tls::CertChain>,
    /// mTLS: the client's leaf public key, recovered from the chain. `None`
    /// when the chain is empty.
    client_leaf_key: Option<AnyPublicKey>,
    /// The scheme our `ServerKeyExchange` is signed under, chosen against
    /// the client's `signature_algorithms` on the ClientHello.
    ske_scheme: Option<SignatureScheme>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under (its `CertificateVerify`), for the negotiated-parameter
    /// report. `None` until then, and on a connection without client
    /// authentication.
    peer_signature_scheme: Option<SignatureScheme>,
    /// RFC 6066 §8: whether the peer offered `status_request` in its CH.
    /// Drives whether we echo the empty extension in SH and emit a
    /// `CertificateStatus` handshake message after `Certificate`. Effective
    /// only when [`crate::tls::ServerIdentity::stapled_ocsp_response`] is set.
    peer_offered_ocsp_staple: bool,

    /// RFC 7627 §5.1 - set when the client offered
    /// `extended_master_secret` and we elected to echo it. Drives the
    /// master-secret derivation (EMS vs legacy).
    pub(crate) ems_negotiated: bool,
    /// Test-only: when `true`, the server pretends it does NOT support
    /// EMS - it ignores the client's offer and never echoes the
    /// extension. Lets the loopback tests drive the legacy fallback
    /// derivation against an EMS-offering client.
    #[cfg(test)]
    pub(crate) test_force_no_ems: bool,
}

// The master secret lives in `session`, which scrubs it on drop.

impl<R: RngCore + straumr_crypto::rng::CryptoRng> ServerConnection12<R> {
    /// Creates a server awaiting a `ClientHello`. `rng` supplies the server
    /// random, the ephemeral key share, and (for RSA-PSS) the salt.
    /// The configuration is shared, unchanged, by every connection built
    /// from the same `Arc`.
    pub fn new(config: impl Into<alloc::sync::Arc<ServerConfig12>>, rng: R) -> Self {
        ServerConnection12 {
            config: config.into(),
            rng,
            state: State::WaitClientHello,
            opening: None,
            rec: Records12::new(),
            declined_hello: false,
            transcript: Transcript::new(),

            ephemeral: None,
            group: None,
            session: Session12::Unnegotiated,
            alpn_negotiated: None,
            peer_server_name: None,
            peer_offered_reneg_info: false,
            peer_formats: false,
            peer_offered_record_size_limit: false,
            client_cert_chain: None,
            client_leaf_key: None,
            ske_scheme: None,
            peer_signature_scheme: None,
            peer_offered_ocsp_staple: false,
            ems_negotiated: false,
            #[cfg(test)]
            test_force_no_ems: false,
        }
    }

    /// [`new`](Self::new), for a ClientHello that was read before its version was known.
    pub(crate) fn opened(
        config: alloc::sync::Arc<ServerConfig12>,
        rng: R,
        opened: super::Opened,
    ) -> Self {
        let mut server = Self::new(config, rng);
        server.rec.io = opened.io;
        server.opening = Some(alloc::boxed::Box::new(opened.offer));
        server
    }

    pub fn peer_certificates(&self) -> Option<&crate::tls::CertChain> {
        self.client_cert_chain.as_ref()
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature, once verified (mTLS only).
    pub fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.peer_signature_scheme
    }

    fn visible_suite(&self) -> Option<SuiteParams> {
        self.session.hello().map(|h| h.suite)
    }

    /// The negotiated cipher suite, available once the
    /// `ClientHello` has been processed.
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.visible_suite().map(|s| s.id)
    }

    /// The ECDHE group of the key exchange, once `ServerKeyExchange` fixed
    /// it.
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.group
    }

    /// Protocol version string (`"TLSv1.2"`) once a CH has been processed.
    #[expect(dead_code)] // introspection not yet surfaced by the public connection wrapper
    pub fn protocol_version(&self) -> Option<&'static str> {
        self.visible_suite().map(|_| "TLSv1.2")
    }

    /// The ALPN protocol the server selected, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_negotiated.as_deref()
    }

    /// SNI host_name the client offered in the `server_name` extension
    /// (RFC 6066 §3). `None` if the client did not send the extension.
    /// Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&str> {
        self.peer_server_name.as_deref()
    }

    /// Borrow the live secret for cross-peer agreement tests.
    #[cfg(test)]
    pub fn master_secret(&self) -> Option<&crate::tls::secret::MasterSecret> {
        self.session.master()
    }

    pub(crate) fn record_size_limit_negotiated(&self) -> bool {
        self.rec.inbound_record_size_limit.is_some()
    }

    /// Whether the handshake negotiated RFC 7627 Extended Master Secret.
    pub fn ems_negotiated(&self) -> bool {
        self.ems_negotiated
    }

    /// RFC 5705 §4 - TLS 1.2 application-layer Exporter. Derives `out.len()`
    /// bytes of keying material from the negotiated `master_secret` under
    /// `(label, context)`. See the [`ClientConnection12::tls_exporter`]
    /// counterpart for the formula, the no-context vs empty-context
    /// distinction and what is refused.
    ///
    /// [`ClientConnection12::tls_exporter`]: super::client12::ClientConnection12::tls_exporter
    pub fn tls_exporter(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        let input = ExporterInput::new(label, context)?;
        if !self.is_handshake_complete() || !self.ems_negotiated {
            return Err(Error::InappropriateState);
        }
        let (h, master) = self.session.keyed()?;
        tls12_exporter(
            h.suite.hash,
            master.bytes(),
            input,
            &h.client_random,
            &h.server_random,
            out,
        );
        Ok(())
    }

    /// Feeds received TLS bytes.
    pub fn read_tls(&mut self, bytes: &[u8]) {
        self.rec.io.feed(bytes);
    }

    /// Removes and returns bytes queued for transmission.
    #[cfg(test)]
    pub fn write_tls(&mut self) -> Vec<u8> {
        self.rec.io.write_tls()
    }

    /// [`write_tls`](Self::write_tls) appending to `out`; returns the count.
    /// Into an empty `out` the buffers trade places, so nothing allocates.
    pub fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.rec.io.write_tls_into(out)
    }

    /// Whether there are bytes queued for transmission.
    pub fn wants_write(&self) -> bool {
        self.rec.io.wants_write()
    }

    /// Bytes queued for transmission and not yet drained.
    pub(crate) fn pending_output(&self) -> usize {
        self.rec.io.pending_output()
    }

    #[cfg(test)]
    pub(crate) fn transcript_len_for_test(&self) -> usize {
        self.transcript.buffered_len()
    }

    /// Whether the handshake is still in progress.
    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected | State::Closed(_))
    }

    /// True once the handshake has actually completed: the client's Finished
    /// verified. Unlike `!is_handshaking()`, this stays `false` when the
    /// connection was closed (by an error or a peer alert) before completion,
    /// so it is the signal to base "peer authenticated" decisions on.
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

    pub(crate) fn queued_close_notify(&self) -> bool {
        self.rec.sent_close_notify()
    }

    /// True once the peer's close_notify alert has been processed.
    ///
    /// After transport EOF, a `false` here means the TLS stream was cut
    /// without a graceful shutdown - for EOF-delimited application
    /// protocols that is a truncation attack indicator (RFC 5246 §7.2.1).
    pub fn received_close_notify(&self) -> bool {
        matches!(
            self.state,
            State::Closed(Closed {
                reason: CloseReason::Graceful,
                ..
            })
        )
    }

    /// Queues application data, refused before the handshake completes and
    /// after our `close_notify`.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        self.rec.check_write_error()?;
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        self.rec.send_application_data(data)
    }

    /// Test hook: emits one protected `application_data` record carrying all
    /// of `data`, bypassing the peer-limit fragmentation of
    /// `send_application_data`, to exercise the peer's RFC 8449 receive-side
    /// enforcement.
    #[cfg(test)]
    pub(crate) fn emit_unfragmented_application_data_for_test(
        &mut self,
        data: &[u8],
    ) -> Result<(), Error> {
        self.rec.emit_encrypted(ContentType::ApplicationData, data)
    }

    /// Removes and returns any received application plaintext.
    #[cfg(test)]
    pub fn take_received_plaintext(&mut self) -> Vec<u8> {
        self.rec.io.take_received()
    }

    /// [`take_received_plaintext`](Self::take_received_plaintext) appending
    /// to `out`; returns the count. Into an empty `out` the buffers trade
    /// places, so nothing allocates.
    pub fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.rec.io.take_received_into(out)
    }

    /// Queues a `close_notify` warning alert. Idempotent: a second call is a
    /// no-op. Afterwards [`Self::send_application_data`] is refused
    /// (RFC 5246 §7.2.1); the read side stays open for the peer's own
    /// `close_notify` and any data it sends before it. A write failure is
    /// reported by the next call to `process_new_packets` or
    /// `send_application_data`.
    pub fn send_close_notify(&mut self) {
        self.rec.send_close_notify();
        // A handshake that is not complete never will be. What is left is to hear how it
        // ends.
        if self.is_handshaking() {
            self.session.forget_master();
            self.ephemeral = None;
            self.rec.forget_staged_write_key();
        }
    }

    pub(crate) fn check_write_error(&self) -> Result<(), Error> {
        self.rec.check_write_error()
    }

    /// Queues a fatal alert with `description` and closes the connection
    /// (see [`crate::tls::Connection::abort_with_alert`]).
    pub(crate) fn abort(&mut self, description: AlertDescription) {
        drop(self.rec.emit_alert(Alert::fatal(description)));
        self.close(CloseReason::Failed);
    }

    fn close(&mut self, reason: CloseReason) {
        if !matches!(self.state, State::Closed(_)) {
            self.state = State::Closed(Closed {
                reason,
                completed: self.is_handshake_complete(),
            });
        }
    }

    /// Processes all buffered records, advancing the handshake; see
    /// [`record12::drive`].
    pub fn process_new_packets(&mut self) -> Result<(), Error> {
        record12::drive(self)
    }

    #[cfg(test)]
    pub(super) fn test_emit_encrypted(
        &mut self,
        ct: ContentType,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.rec.emit_encrypted(ct, payload)
    }

    fn handle_handshake(&mut self, msg: &[u8]) -> Result<(), Error> {
        let (msg_type, body) = read_handshake(msg)?;

        // RFC 5246 §7.4.1.1: `HelloRequest` is server-emitted only. A client
        // that sends one to us is misbehaving - reject in every state.
        if msg_type == hs_type::HELLO_REQUEST {
            return Err(Fault::HelloRequestFromClient.into());
        }

        match self.state {
            State::WaitClientHello => self.on_client_hello(msg_type, body, msg),
            State::WaitClientCertificate => self.on_client_certificate(msg_type, body, msg),
            State::WaitClientKeyExchange => self.on_client_key_exchange(msg_type, body, msg),
            State::WaitClientCertVerify => self.on_client_cert_verify(msg_type, body, msg),
            State::WaitClientFinished => self.on_client_finished(msg_type, body, msg),
            State::Connected if msg_type == hs_type::CLIENT_HELLO => {
                if !self.declined_hello {
                    self.declined_hello = true;
                    self.rec
                        .emit_alert(Alert::warning(AlertDescription::NoRenegotiation))?;
                }
                Ok(())
            }
            State::Connected => Err(Fault::AfterFinished(Message::of(msg_type)).into()),
            State::Closed(_) => Err(Fault::AfterEnd(Message::of(msg_type)).into()),
        }
    }

    fn on_client_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::CLIENT_HELLO {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::ClientHello).into());
        }
        // RFC 5246 §7.4.1.2: `SessionID<0..32>`. The shared codec rejects a
        // longer one with `decode_error`.
        let offer = match self.opening.take() {
            Some(offer) => *offer,
            None => DecodedHello::decode(body)?,
        };
        let ch = &offer.hello;
        let fields = OfferedHello::parse(ch);

        // A version-spanning server can also negotiate TLS 1.3. Its
        // dispatcher chose this engine because the client did not offer it.
        if ch.cipher_suites.contains(&CipherSuite::TLS_FALLBACK_SCSV) && self.config.supports_tls13
        {
            return Err(Error::InappropriateFallback);
        }
        offer.check_version12()?;
        let offered = fields.signatures()?;
        // RFC 8422 §§5.1, 5.3. Both extensions are optional.
        let groups = fields.groups()?;
        self.peer_formats = fields.point_formats()?;

        self.peer_server_name = fields.server_name()?;
        let alpn = super::common::select_alpn(
            fields.alpn()?.as_deref(),
            &self.config.common.alpn_protocols,
            ProtocolVersion::TLSv1_2,
        )?;

        // record_size_limit (RFC 8449): the client's value bounds what we
        // send; when we echo our own (configured) value it binds what the
        // client sends under the keys this handshake establishes. §4: a
        // server MUST NOT enforce the protocol maximum on the client's value
        // (it may be enabled by an extension or version we do not
        // understand), so it is clamped rather than rejected; only a value
        // below 64 is `illegal_parameter`.
        if let Some(limit) = fields.record_limit()? {
            self.peer_offered_record_size_limit = true;
            self.rec.peer_record_size_limit = Some(limit);
            self.rec.inbound_record_size_limit = self.config.common.record_size_limit;
        }

        // RFC 6066 §8: detect OCSP-stapling opt-in. We check the body
        // shape unconditionally and remember the offer; the SH echo and the
        // `CertificateStatus` emission below are both gated on this flag and
        // on `config.common.stapled_ocsp_response` being set.
        self.peer_offered_ocsp_staple = fields.ocsp()?;

        // RFC 5746 §3.6: echo `renegotiation_info` iff the peer signalled
        // secure renegotiation - through the extension, or through the
        // `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` pseudo-suite (0x00FF), which
        // is what OpenSSL clients before 3.2 send on an initial handshake
        // instead of the extension. A strict client that signalled either
        // way and gets no echo aborts with "unsafe legacy renegotiation
        // disabled".
        self.peer_offered_reneg_info = fields.renegotiation()?
            || ch
                .cipher_suites
                .contains(&CipherSuite::EMPTY_RENEGOTIATION_INFO_SCSV);

        // RFC 7627 §5.1: client may offer `extended_master_secret`
        // (empty body). When present and well-formed we elect to echo it,
        // switching the master-secret derivation. Modern clients (rustls,
        // BoringSSL, OpenSSL, NSS) require EMS by default.
        #[cfg(test)]
        let echo_ems = !self.test_force_no_ems;
        #[cfg(not(test))]
        let echo_ems = true;
        let client_offered_ems = fields.extended_master_secret()?;
        self.ems_negotiated = client_offered_ems && echo_ems;
        if self.config.common.require_extended_master_secret && !client_offered_ems {
            return Err(Error::ExtendedMasterSecretRequired);
        }

        // First, or a client that has no curve for our certificate and so offers no scheme
        // for it either would be told of the schemes.
        if let (Some(gs), SigningKey::Ecdsa(key)) = (&groups, &self.config.identity.key)
            && !super::client12::admits_signing_curve(gs, key.curve())
        {
            return Err(Error::NothingInCommon(Negotiated::Group));
        }
        // The list decides what this server signs with. That its certificates should be
        // signed with something listed as well (§7.4.2) is not held up: there is no other
        // chain to send, a client that cannot check this one refuses it, and one that has
        // the issuer or the leaf already goes on. Nothing broken gets this far, since no
        // identity shows such a signature, by SHA-1 say, unless it is a self-signed one's own.
        //
        // Without signature_algorithms RFC 5246 §7.4.1.4.1 defaults
        // to SHA-1, which this profile does not support.
        let offered = offered.ok_or(Error::NothingInCommon(Negotiated::SignatureScheme))?;
        self.ske_scheme = Some(self.config.signature_scheme(&offered)?);
        let group = self
            .config
            .groups
            .iter()
            .copied()
            .find(|g| groups.as_ref().is_none_or(|gs| gs.contains(g)))
            .ok_or(Error::NothingInCommon(Negotiated::Group))?;
        let sig_kind = self.config.sig_kind().ok_or(Error::UnsupportedKeyType)?;
        let candidates: Vec<SuiteParams> = self
            .config
            .cipher_suites
            .iter()
            .copied()
            .filter(|p| p.sig_kind == Some(sig_kind))
            .collect();
        let suite = super::choose_suite(
            &candidates,
            |p| p.suite,
            &ch.cipher_suites,
            self.config.common.prefer_client_order,
        )
        .ok_or(Error::NothingInCommon(Negotiated::CipherSuite))?;

        // Pin the transcript hash now that we know the suite.
        self.transcript.set_alg(suite.hash);
        self.transcript.update(raw);

        // Server random. RFC 8446 §4.1.3: embed the `DOWNGRD\x01` downgrade
        // sentinel ONLY when this deployment is TLS-1.3-capable (a
        // version-spanning server that negotiated down to 1.2). A pinned 1.2
        // server must NOT set it, or 1.3-capable clients abort the handshake.
        let mut server_random: Random = [0u8; 32];
        self.rng
            .try_fill_bytes(&mut server_random)
            .map_err(Error::Entropy)?;
        if self.config.supports_tls13 {
            apply_downgrade_sentinel(&mut server_random);
        }

        let hello = Hello12 {
            suite,
            client_random: ch.random,
            server_random,
        };
        self.session = Session12::Hello(hello);
        self.group = Some(group);

        // Emit the server flight: SH, Certificate, SKE, [CertificateRequest],
        // ServerHelloDone. Per RFC 5246 §7.3, CertificateRequest comes
        // AFTER ServerKeyExchange and BEFORE ServerHelloDone.
        self.alpn_negotiated = alpn;
        self.send_server_hello(&hello);
        self.send_certificate();
        // RFC 6066 §8: `CertificateStatus` (type 22) is sent right after
        // `Certificate`, before `ServerKeyExchange`. We only get here when
        // we echoed `status_request` in SH (gated on both peer offer and
        // configured staple), so emit the staple unconditionally now.
        let config = Arc::clone(&self.config);
        if let Some(ocsp) = config.common.stapled_ocsp_response.as_deref()
            && self.peer_offered_ocsp_staple
        {
            self.send_certificate_status(ocsp);
        }
        self.send_server_key_exchange(&hello, group)?;
        if self.config.common.client_auth.is_some() {
            self.send_certificate_request();
        }
        self.send_server_hello_done();

        // mTLS: the client's first message after our SHDone is Certificate.
        self.state = if self.config.common.client_auth.is_some() {
            State::WaitClientCertificate
        } else {
            State::WaitClientKeyExchange
        };
        Ok(())
    }

    fn send_server_hello(&mut self, hello: &Hello12) {
        let suite = hello.suite;
        let sr = hello.server_random;

        let mut extensions: Vec<(ExtensionType, Vec<u8>)> = Vec::new();
        if self.peer_offered_reneg_info {
            extensions.push(ext::renegotiation_info_empty());
        }
        if let Some(p) = self.alpn_negotiated.as_ref() {
            extensions.push(ext::alpn_protocols(&[p.as_slice()]));
        }
        // RFC 7627 §5.1: echo `extended_master_secret` when negotiated.
        if self.ems_negotiated {
            extensions.push(ext::extended_master_secret_empty());
        }
        if self.peer_formats {
            extensions.push(ext::ec_point_formats());
        }
        if let (Some(limit), true) = (
            self.config.common.record_size_limit,
            self.peer_offered_record_size_limit,
        ) {
            extensions.push(ext::record_size_limit(
                limit.announced(ProtocolVersion::TLSv1_2),
            ));
        }
        // RFC 6066 §8: echo an empty `status_request` in SH only when the
        // client offered it AND we have a staple to emit, since the echo
        // commits us to follow with a `CertificateStatus` handshake message.
        if self.peer_offered_ocsp_staple && self.config.common.stapled_ocsp_response.is_some() {
            extensions.push(ext::status_request_sh_ack());
        }

        // The client's `session_id` is never echoed: there is no session behind
        // it, so an echo would promise a resumption we cannot honour.
        let sh = ServerHello {
            random: sr,
            session_id: Vec::new(),
            cipher_suite: suite.suite,
            extensions,
        }
        .encode();
        self.transcript.update(&sh);
        self.rec.emit_plain(ContentType::Handshake, &sh);
    }

    fn send_certificate(&mut self) {
        let msg = CertificateList::encode(
            self.config.identity.chain(),
            CertificateFormat::Tls12,
            |_| Vec::new(),
        );
        self.transcript.update(&msg);
        self.rec.emit_plain(ContentType::Handshake, &msg);
    }

    /// RFC 6066 §8: emit a `CertificateStatus` handshake message carrying the
    /// stapled OCSP response `ocsp`. Called right after `send_certificate`,
    /// when the ServerHello echoed an empty `status_request`.
    fn send_certificate_status(&mut self, ocsp: &[u8]) {
        let msg = crate::tls::codec::handshake12::encode_certificate_status(ocsp);
        self.transcript.update(&msg);
        self.rec.emit_plain(ContentType::Handshake, &msg);
    }

    /// RFC 5246 §7.4.4: emit a `CertificateRequest` listing the cert types
    /// and signatures the policy permits, and an empty CA
    /// list (we accept any chain that validates against the configured `roots`).
    ///
    /// The version has one list for the client's own signature and for those on its
    /// certificates. This is the one for its own, which `on_client_cert_verify`
    /// holds it to: listing what the policy permits on certificates alone, as
    /// RSA PKCS#1 with SHA-512 by default, would invite a signature that is
    /// then refused. The chain is judged by the policy, whatever is listed.
    fn send_certificate_request(&mut self) {
        let request = &self.config.request;
        let cr = CertificateRequest12 {
            cert_types: request.certificate_types(),
            sig_schemes: request.schemes.clone(),
            cas: Vec::new(),
        };
        let bytes = cr.encode();
        self.transcript.update(&bytes);
        self.rec.emit_plain(ContentType::Handshake, &bytes);
    }

    /// mTLS: process the client's `Certificate` message. An empty chain is
    /// allowed only when policy is `required = false`; in that case we skip
    /// straight past `WaitClientCertVerify` to `WaitClientKeyExchange`
    /// (CertificateVerify is omitted per RFC 5246 §7.4.8).
    fn on_client_certificate(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::Certificate).into());
        }
        let chain = super::peer::certificate_list(
            body,
            CertificateFormat::Tls12,
            straumr_diagnostics::TlsRole::Server,
        )?
        .into_chain();
        let policy = self
            .config
            .common
            .client_auth
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        let Some(chain) = crate::tls::CertChain::new(chain) else {
            if policy.required {
                return Err(Error::CertificateRequired);
            }
            self.transcript.update(raw);
            self.client_cert_chain = None;
            self.client_leaf_key = None;
            self.state = State::WaitClientKeyExchange;
            return Ok(());
        };
        // Validate the chain, enforcing the client cert's validity period at
        // the one verification time. mTLS: the leaf is a client cert, so
        // require `id-kp-clientAuth` EKU.
        let leaf_key = super::peer::judge_client(&self.config.common, &policy.roots, &chain)?;
        self.transcript.update(raw);
        self.client_cert_chain = Some(chain);
        self.client_leaf_key = Some(leaf_key);
        self.state = State::WaitClientKeyExchange;
        Ok(())
    }

    /// mTLS: verify the client's `CertificateVerify` over the raw transcript
    /// up to and including `ClientKeyExchange` (RFC 5246 §7.4.8). The signer
    /// hashes internally, so we pass the unmodified transcript bytes.
    fn on_client_cert_verify(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CERTIFICATE_VERIFY {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::CertificateVerify).into());
        }
        let CertificateVerify { scheme, signature } = CertificateVerify::decode(body)?;
        // RFC 5246 §7.4.8: "The hash and signature algorithms used in the
        // signature MUST be one of those present in the
        // supported_signature_algorithms field of the CertificateRequest
        // message." That list holds nothing TLS 1.2 does not define, so this
        // is also what refuses an ML-DSA or Brainpool-TLS-1.3 code point.
        if !self.config.request.schemes.contains(&scheme) {
            return Err(Fault::UnofferedScheme(Message::CertificateVerify).into());
        }

        let leaf_key = self
            .client_leaf_key
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        // The signed bytes are exactly the transcript buffer at this point
        // (CH..CKE inclusive). The registry verifier hashes internally.
        let message = self.transcript.buffered_bytes().to_vec();
        verify_signature(
            ProtocolVersion::TLSv1_2,
            Message::CertificateVerify,
            scheme,
            leaf_key,
            &message,
            signature,
            &self.config.common.signature_policy,
        )?;
        self.peer_signature_scheme = Some(scheme);

        self.transcript.update(raw);
        self.state = State::WaitClientFinished;
        Ok(())
    }

    fn send_server_key_exchange(
        &mut self,
        hello: &Hello12,
        group: NamedGroup,
    ) -> Result<(), Error> {
        let cr = hello.client_random;
        let sr = hello.server_random;

        // Generate our ephemeral key and capture the on-wire share.
        let curve =
            Curve::of(group).ok_or(Error::Internal(crate::tls::InternalFault::UnsupportedGroup))?;
        let own = EcdheKey::generate(curve, &mut self.rng)?;
        let point = crate::tls::crypto::kex::outgoing(own.share());
        self.ephemeral = Some(own);

        let to_sign = signed_message(&cr, &sr, group, &point);
        // Settled against the client's offer on the ClientHello.
        let scheme = self.ske_scheme.ok_or(Error::InappropriateState)?;
        let signature = self.config.identity.key.sign(
            ProtocolVersion::TLSv1_2,
            scheme,
            &to_sign,
            Some(&mut self.rng),
        )?;

        let ske = ServerKeyExchange {
            group,
            point,
            scheme,
            signature,
        }
        .encode();
        self.transcript.update(&ske);
        self.rec.emit_plain(ContentType::Handshake, &ske);
        Ok(())
    }

    fn send_server_hello_done(&mut self) {
        let shd = ServerHelloDone.encode();
        self.transcript.update(&shd);
        self.rec.emit_plain(ContentType::Handshake, &shd);
    }

    fn on_client_key_exchange(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        if msg_type != hs_type::CLIENT_KEY_EXCHANGE {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::ClientKeyExchange).into());
        }
        let cke = ClientKeyExchange::decode(body)?;
        let hello = self.session.negotiated()?;
        let suite = hello.suite;

        // Complete ECDHE and derive the premaster. Our key is of no use after that.
        let own = self.ephemeral.take().ok_or(Error::InappropriateState)?;
        let premaster = own.agree(&cke.point, Message::ClientKeyExchange)?;
        drop(own);

        // master_secret + key_block. The transcript at this point covers
        // CH .. SH .. Cert .. SKE .. (CertReq?) .. SHDone, and we are
        // about to feed CKE. EMS (RFC 7627 §4) requires the session_hash
        // to span CH..CKE inclusive - so we update the transcript with
        // `raw` (the CKE) BEFORE deriving and snapshot the hash here.
        self.transcript.update(raw);
        let cr = hello.client_random;
        let sr = hello.server_random;
        let master = if self.ems_negotiated {
            let sh = self.transcript.current_hash()?;
            extended_master_secret(suite.hash, &premaster, sh.as_slice())
        } else {
            master_secret(suite.hash, &premaster, &cr, &sr)
        };
        // The raw ECDHE premaster is no longer needed once the master secret is
        // derived; scrub it so it does not linger in freed memory.
        drop(premaster);
        if let Some(kl) = self.config.common.key_log.as_ref() {
            kl.log_master_secret(&cr, master.bytes());
        }
        // key_block (RFC 5246 §6.3), laid out per the suite's AEAD (RFC 5288
        // §3 / RFC 7905 §2) by `derive_pair`. Stash the crypters; we install
        // the read side on the peer's CCS and the write side after we emit
        // our own CCS.
        let (client_crypter, server_crypter) =
            RecordCrypter12::derive_pair(suite.hash, suite.aead, master.bytes(), &sr, &cr);
        self.rec
            .stage_keys(client_crypter.into(), server_crypter.into());
        self.session.derive(master)?;

        // CKE was already added to the transcript above for the EMS path.
        // mTLS: if the client presented a non-empty Certificate, the next
        // message is CertificateVerify (RFC 5246 §7.4.8). Otherwise skip
        // straight to expecting their CCS + Finished.
        self.state = if self.client_leaf_key.is_some() {
            State::WaitClientCertVerify
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    fn on_client_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::Finished).into());
        }
        let body = Finished::decode_tls12(body)?;
        if !self.rec.peer_keys_active() {
            return Err(Fault::FinishedBeforeChange.into());
        }
        let (hello, master) = self.session.keyed()?;
        let suite = hello.suite;

        // Defense-in-depth (RFC 5246 §7.4.6): when client auth is REQUIRED, a
        // validated client leaf key MUST be present before we accept the
        // connection. The normal flow already enforces this (on_certificate
        // rejects an empty chain, and CertificateVerify must validate against
        // `client_leaf_key`), but the invariant otherwise rests solely on
        // state-ordering. Re-check it here so no future state-machine change
        // can let a required-cert handshake reach `Connected` unauthenticated.
        if self
            .config
            .common
            .client_auth
            .as_ref()
            .is_some_and(|p| p.required)
            && self.client_leaf_key.is_none()
        {
            return Err(Error::CertificateRequired);
        }

        // The transcript at this point covers CH..CKE (and CertVerify if
        // mTLS was negotiated); the client's verify_data is over exactly
        // that prefix.
        let th = self.transcript.current_hash()?;
        crate::tls::crypto::prf::verify_finished(
            suite.hash,
            master.bytes(),
            Label::CLIENT_FINISHED,
            th.as_slice(),
            body,
        )?;
        self.transcript.update(raw);

        // Emit our CCS (plaintext, outside the transcript) and install the
        // server write crypter.
        self.rec.change_to_staged_write_key()?;

        // Compute and emit our Finished under the freshly installed crypter.
        let master = self.session.keyed()?.1;
        let th2 = self.transcript.current_hash()?;
        let verify_data = finished_verify_data(
            suite.hash,
            master.bytes(),
            Label::SERVER_FINISHED,
            th2.as_slice(),
        );
        let finished = Finished(&verify_data).encode();
        self.rec.emit_encrypted(ContentType::Handshake, &finished)?;

        self.rec.close_ccs_window();
        // Kept for exporters alone, and those need the extension.
        if !self.ems_negotiated {
            self.session.forget_master();
        }
        self.transcript.seal();
        self.state = State::Connected;
        Ok(())
    }
}

/// RFC 8446 §4.1.3 marks a TLS 1.3 server negotiating TLS 1.2.
fn apply_downgrade_sentinel(sr: &mut [u8; 32]) {
    sr[24..].copy_from_slice(&crate::tls::codec::DOWNGRADE_SENTINEL_TLS12);
}

impl<R: RngCore + straumr_crypto::rng::CryptoRng> Engine12 for ServerConnection12<R> {
    fn records(&mut self) -> &mut Records12 {
        &mut self.rec
    }

    fn inbound(&self) -> Inbound {
        Inbound {
            version: if self.state == State::WaitClientHello {
                VersionRule::ClientFirstFlight
            } else {
                VersionRule::Negotiated
            },
            awaiting_finished: self.state == State::WaitClientFinished,
            connected: self.state == State::Connected,
        }
    }

    fn received_close_notify(&self) -> bool {
        self.received_close_notify()
    }

    fn handshake_completed(&self) -> bool {
        self.is_handshake_complete()
    }

    fn handle_handshake(&mut self, msg: &[u8]) -> Result<(), Error> {
        ServerConnection12::handle_handshake(self, msg)
    }

    fn close(&mut self, reason: CloseReason) {
        ServerConnection12::close(self, reason);
    }
}

#[cfg(test)]
mod tests;
