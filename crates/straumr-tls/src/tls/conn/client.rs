//! The TLS 1.3 client handshake.
//!
//! [`ClientConnection`] drives a full 1-RTT client handshake over the sans-I/O
//! [`ConnectionCore`]: it emits a `ClientHello`, processes the server flight
//! (`ServerHello`, then the encrypted `EncryptedExtensions`, `Certificate`,
//! `CertificateVerify`, `Finished`), authenticates the server, and sends its
//! own `Finished`, after which application data flows under the application
//! traffic keys.

use super::completion::{Established, PeerFinished};
use super::engine::{
    Cx, Engine, Observations, Progress, Received, RecordLayer, Retry, Side, Step, Unsigned, send,
};
use super::peer::{ServerCertificates, VerifiedServer};
use super::record13::ConnectionCore;
use crate::tls::codec::extension as ext;
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, CipherSuite, ClientHello, Cursor,
    EncryptedExtensions, ExtensionType, NamedGroup, Random, RawExtension, ServerHello,
    SignatureScheme, hs_type, validate_new_session_ticket,
};
use crate::tls::crypto::kex::tls13::ClientExchange;
use crate::tls::crypto::sign::{SigningSeed, sign_client_certificate_verify};
use crate::tls::crypto::{
    KeySchedule, Secret, SuiteParams, TrafficSecret, Transcript, certificate_verify_content,
    lookup_suite,
};
use crate::tls::limits::MAX_HRR_COOKIE_LEN;
use crate::tls::opts::{ClientCommon, EngineIdentity};
use crate::tls::plan::ClientPlan;
use crate::tls::{
    CertChain, CertificateMessageLimit, Due, Error, ExtensionRule, FormRule,
    HandshakeField as Field, HandshakeMessage as Message, InternalFault, ProtocolFault as Fault,
    ProtocolVersion, ReferenceName, RetryRequest, SigningKey, VersionFault, Versions,
};
#[cfg(test)]
use crate::tls::{RootCertStore, crypto::default_suites};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::rng::{CryptoRng, RngCore};

/// Configuration for a TLS client.
///
/// `pub(crate)`: external users build a [`crate::tls::ClientConfig`], from which
/// [`crate::tls::Connection::client`] makes this one.
#[derive(Clone)]
pub(crate) struct ClientConfig {
    pub(crate) common: Arc<ClientCommon>,
    /// What the hellos say. If it has TLS 1.2 as well, there is
    /// `ec_point_formats` and `extended_master_secret` in them, and on a 1.2
    /// ServerHello the engine hands off rather than erroring.
    pub(crate) plan: Arc<ClientPlan>,
    /// Exercise future-version ClientHello values outside local policy.
    #[cfg(test)]
    pub test_wire_record_limit: Option<u16>,
}

impl ClientConfig {
    #[cfg(test)]
    pub fn trusting(roots: RootCertStore) -> Self {
        let common = ClientCommon {
            roots,
            ..Default::default()
        };
        let plan = ClientPlan::of_defaults(&common, Versions::Tls13);
        Self::new(Arc::new(common), Arc::new(plan))
    }

    /// The same with TLS 1.2 beside it.
    #[cfg(test)]
    pub(crate) fn spanning(mut self) -> Self {
        self.plan = Arc::new(ClientPlan::of_defaults(&self.common, Versions::Both));
        self
    }
    pub(crate) fn new(common: Arc<ClientCommon>, plan: Arc<ClientPlan>) -> Self {
        ClientConfig {
            common,
            plan,
            #[cfg(test)]
            test_wire_record_limit: None,
        }
    }

    fn offers_tls12(&self) -> bool {
        self.plan.versions != Versions::Tls13
    }
}

/// A TLS 1.3 client connection.
pub(crate) type ClientConnection = Engine<Client13>;

/// What a TLS 1.3 client keeps.
pub(crate) struct Client13 {
    pub(super) config: ClientConfig,
    pub(super) server_name: Option<ReferenceName>,
    /// The body of the `CertificateRequest`, of which only one list is of use here.
    #[cfg(test)]
    pub(super) certificate_request: Vec<u8>,
}

/// The offer and signing reservation handed to TLS 1.2. Only the first
/// ClientHello is in the transcript, with no hash selected yet.
pub(crate) struct SentHello {
    pub(super) transcript: Transcript<()>,
    pub(super) random: Random,
    pub(super) suites: Vec<CipherSuite>,
    pub(super) groups: Vec<NamedGroup>,
    pub(super) schemes: Vec<SignatureScheme>,
    pub(super) extensions: Vec<ExtensionType>,
    pub(super) signing_seed: Option<SigningSeed>,
}

/// The client handshake progress, by what is due.
pub(crate) enum ClientState {
    ServerHello(Box<Offered>),
    EncryptedExtensions(Box<Keyed>),
    /// A `CertificateRequest` can come first.
    Certificate(Box<Keyed>, CertificateAnswer),
    CertificateVerify(Box<Keyed>, CertificateAnswer, Box<ServerCertificates>),
    Finished(Box<Keyed>, CertificateAnswer, Box<VerifiedServer>),
    /// The caller owes us the signature of our `CertificateVerify`. Nothing of our flight has
    /// been emitted, our Certificate included.
    Signature(Box<UnsignedFlight>),
}

impl ClientState {
    #[cfg(test)]
    pub(super) fn client_handshake_secret(&self) -> Option<&TrafficSecret> {
        match self {
            // Our Finished still needs this while the signer is working.
            Self::Signature(flight) => Some(&flight.tail.handshake),
            _ => self.keyed().map(|keyed| keyed.client.as_ref()),
        }
    }

    #[cfg(test)]
    pub(super) fn keyed(&self) -> Option<&Keyed> {
        match self {
            Self::ServerHello(_) | Self::Signature(_) => None,
            Self::EncryptedExtensions(keyed)
            | Self::Certificate(keyed, _)
            | Self::CertificateVerify(keyed, ..)
            | Self::Finished(keyed, ..) => Some(keyed),
        }
    }
}

/// Our hello is out.
pub(crate) struct Offered {
    /// Every ephemeral key there is, including unused reservations for a retry.
    exchange: ClientExchange,
    signing_seed: Option<SigningSeed>,
    /// Those of the first hello, which the second has as well (RFC 8446 §4.1.2). Only
    /// its key shares are narrowed to the group that the retry selected.
    random: Random,
    pub(super) suites: Vec<CipherSuite>,
    groups: Vec<NamedGroup>,
    /// The extensions of the last ClientHello sent, which are the ones the
    /// server may answer (RFC 8446 §4.2).
    extensions: Vec<ExtensionType>,
    pub(super) round: Round,
}

/// Which hello the server has to answer.
pub(super) enum Round {
    First(Transcript<()>),
    /// RFC 8446 section 4.1.4 pins the suite even on a cookie-only retry.
    Retried(Transcript, SuiteParams),
}

/// The ServerHello fixed the keys of the handshake.
pub(crate) struct Keyed {
    pub(super) transcript: Transcript,
    signing_seed: Option<SigningSeed>,
    random: Random,
    pub(super) extensions: Vec<ExtensionType>,
    pub(super) server: Box<ServerKeys>,
    /// `client_handshake_traffic_secret`, for our Finished.
    pub(super) client: Box<TrafficSecret>,
}

/// The key schedule and `server_handshake_traffic_secret`, which go with the server's
/// Finished. RFC 8446 §7.1 has a secret
/// erased once everything that comes from it was derived: the master secret would give the
/// first application keys back, which key updates are there to prevent. Kept in a box and
/// used where it is, since a secret that is moved away stays behind as well.
pub(super) struct ServerKeys {
    schedule: KeySchedule,
    pub(super) secret: TrafficSecret,
}

/// What the server's `CertificateRequest` has us do. Settled when that arrives, since its
/// list of algorithms can take most of 64 KiB and serves nothing else.
pub(crate) enum CertificateAnswer {
    /// There was none.
    NotAsked,
    /// No certificate of ours is configured, or its key signs under nothing on the list. We
    /// say so with an empty `Certificate`.
    Without,
    /// Our `CertificateVerify` is under this, which is on the list as RFC 8446 §4.4.3
    /// requires.
    Under(SignatureScheme, Arc<EngineIdentity>),
}

/// What is left to complete the handshake once our `CertificateVerify` is out.
struct Tail {
    transcript: Transcript,
    handshake: Box<TrafficSecret>,
    application: Box<TrafficSecret>,
    exporter: Box<Secret>,
    server: PeerFinished<VerifiedServer>,
}

/// A client flight without its signature.
pub(crate) struct UnsignedFlight {
    /// The signature input covers `certificate`.
    unsigned: Unsigned,
    /// Our `Certificate` message. It is neither sent nor in the
    /// transcript: a device can be asked to sign in order to refuse on its owner's
    /// behalf, and then the server is not to see who that is.
    pub(super) certificate: Vec<u8>,
    identity: Arc<EngineIdentity>,
    tail: Tail,
}

impl ClientConnection {
    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// Reserve entropy for every group in the offer, including possible retries.
    pub fn new<R: RngCore + CryptoRng>(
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
    pub(crate) fn new_with_offer<R: RngCore + CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Self {
        Self::new_with_offer_inner(config, server_name, rng, suites, groups, groups)
            .expect("ClientConnection::new_with_offer: could not build ClientHello")
    }

    /// Like [`new_with_offer`](Self::new_with_offer) but only includes `key_share` entries for
    /// the groups listed in `share_groups` (a subset of `groups`). Lets a test
    /// drive a deployment where the client advertises more groups in
    /// `supported_groups` than it ships shares for - the configuration HRR
    /// exists to fix.
    #[cfg(test)]
    pub(crate) fn new_with_offer_partial_shares<R: RngCore + CryptoRng>(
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

    fn new_with_offer_inner<R: RngCore + CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        share_groups: &[NamedGroup],
    ) -> Result<Self, Error> {
        let exchange = ClientExchange::new(groups, share_groups, rng)?;
        let mut random: Random = [0u8; 32];
        rng.try_fill_bytes(&mut random).map_err(Error::Entropy)?;
        let signing_seed = SigningSeed::reserve(config.common.identity.as_deref(), rng)?;
        let mut records = ConnectionCore::new_client(config.offers_tls12());
        let side = Client13 {
            config,
            server_name,
            #[cfg(test)]
            certificate_request: Vec::new(),
        };
        let (suites, groups) = (suites.to_vec(), groups.to_vec());
        let (hello, extensions) = side.hello(random, &suites, &groups, &exchange, None)?;
        let mut transcript = Transcript::new();
        transcript.update(&hello);
        records.emit_handshake(&hello);
        records.check_write_error()?;
        let offered = Offered {
            exchange,
            signing_seed,
            random,
            suites,
            groups,
            extensions,
            round: Round::First(transcript),
        };
        let state = ClientState::ServerHello(Box::new(offered));
        Ok(Engine::at(side, records, state))
    }
}

impl Client13 {
    /// The ClientHello, and which extensions it has. The one after a retry is the same offer
    /// with the current shares and its `cookie`, if it brought one.
    fn hello(
        &self,
        random: Random,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
        exchange: &ClientExchange,
        cookie: Option<RawExtension>,
    ) -> Result<(Vec<u8>, Vec<ExtensionType>), Error> {
        let offers_tls12 = self.config.offers_tls12();
        let mut extensions = alloc::vec![
            ext::supported_groups_list(groups),
            ext::signature_algorithms_list(&self.config.plan.schemes),
            if offers_tls12 {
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
        if offers_tls12 {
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
            let protocols = self.config.common.alpn_protocols.iter();
            let protocols: Vec<&[u8]> = protocols.map(Vec::as_slice).collect();
            extensions.push(ext::try_alpn_protocols(&protocols)?);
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
        extensions.extend(cookie);
        let offered = extensions.iter().map(|(ty, _)| *ty).collect();
        // `try_encode` rather than `encode`: the extension list can carry the
        // `cookie` of a HelloRetryRequest, echoed verbatim, so an overlong
        // hello must surface as an error instead of tripping the encoder's
        // length assertion.
        let bytes = ClientHello {
            // RFC 8446 §4.1.2: TLS 1.3 keeps `legacy_version = 0x0303` and
            // signals the real version via `supported_versions`.
            legacy_version: ProtocolVersion::TLSv1_2.as_u16(),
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
}

impl Side for Client13 {
    type Records = ConnectionCore;
    type State = ClientState;
    /// The ServerHello selected TLS 1.2: the rest of the server's flight
    /// must not be parsed by this engine. The version-spanning front-end
    /// re-feeds it to a TLS 1.2 engine that goes on from our hello.
    type Handoff = SentHello;
    #[cfg(feature = "ureq")]
    const IS_CLIENT: bool = true;

    fn certificate_due(&self, state: &ClientState) -> Option<CertificateMessageLimit> {
        matches!(state, ClientState::Certificate(..))
            .then_some(self.config.common.certificate_message)
    }

    fn on_message(cx: &mut Cx<'_, Self>, state: ClientState, message: Received<'_>) -> Step<Self> {
        match state {
            ClientState::ServerHello(offered) => on_server_hello(cx, offered, message),
            ClientState::EncryptedExtensions(keyed) => on_encrypted_extensions(cx, keyed, message),
            ClientState::Certificate(keyed, answer) => on_certificate(cx, keyed, answer, message),
            ClientState::CertificateVerify(mut keyed, answer, certificates) => {
                let server = certificates.prove13(
                    &cx.side.config.common,
                    cx.side.server_name.as_ref(),
                    &cx.side.config.plan.schemes,
                    &mut keyed.transcript,
                    message,
                )?;
                cx.observed.peer_signature_scheme = Some(server.scheme());
                let next = ClientState::Finished(keyed, answer, Box::new(server));
                Ok(Progress::Continue(next))
            }
            ClientState::Finished(keyed, answer, server) => {
                on_finished(cx, *keyed, answer, *server, message)
            }
            // The server is past its Finished then.
            ClientState::Signature(_) => Err(Error::InappropriateState),
        }
    }

    /// RFC 8446 §4.6:
    ///
    /// * `NewSessionTicket` (type 4) is checked and dropped. This client asks
    ///   for none, but some servers send them all the same, and nothing here
    ///   resumes a session. A client that does not is to ignore them (RFC 9846
    ///   §4.7.1), also one that comes before our own Finished.
    /// * `KeyUpdate` (type 24) rolls the read key forward and, if requested,
    ///   the write key plus an outgoing reply (`update_not_requested`).
    /// * Anything else fails with `unexpected_message`.
    fn on_post_handshake(records: &mut ConnectionCore, message: Received<'_>) -> Result<(), Error> {
        match message.kind() {
            hs_type::NEW_SESSION_TICKET => validate_new_session_ticket(message.body()),
            hs_type::KEY_UPDATE => records.receive_key_update(message.body()),
            _ => Err(Fault::AfterFinished(message.name()).into()),
        }
    }

    #[cfg(test)]
    fn holds_key_schedule(state: &ClientState) -> bool {
        state.keyed().is_some()
    }

    fn unsigned(state: &ClientState) -> Option<&Unsigned> {
        match state {
            ClientState::Signature(flight) => Some(&flight.unsigned),
            _ => None,
        }
    }

    /// If it is by the key of our leaf, the
    /// certificate, the signature and the rest of the flight go out.
    fn on_signature(cx: &mut Cx<'_, Self>, state: ClientState, signature: &[u8]) -> Step<Self> {
        let ClientState::Signature(flight) = state else {
            return Err(Error::InappropriateState);
        };
        let Unsigned { scheme, content } = &flight.unsigned;
        flight
            .identity
            .check_own_signature(*scheme, content, signature)?;
        cx.records.hold_replies();
        flight.finish(cx, signature)
    }
}

/// Whether every one of `extensions` answers our last hello, which had those `offered`, and has
/// a place in `message`.
fn check_responses(
    offered: &[ExtensionType],
    extensions: &[RawExtension],
    message: Message,
) -> Result<(), Error> {
    extensions
        .iter()
        .try_for_each(|(ty, _)| ext::check_response(*ty, offered, message))
}

fn on_server_hello(
    cx: &mut Cx<'_, Client13>,
    offered: Box<Offered>,
    message: Received<'_>,
) -> Step<Client13> {
    message.require(hs_type::SERVER_HELLO, Due::ServerHello)?;
    let sh = ServerHello::decode(message.body())?;
    if is_hello_retry_request(&sh.random) {
        cx.records
            .require_handshake_boundary(Message::HelloRetryRequest)?;
        return on_hello_retry_request(cx, offered, &sh, message);
    }

    // RFC 8446 §4.1.3: a ServerHello carrying the downgrade sentinel
    // "DOWNGRD\x01" (TLS 1.2) or "...\x00" (TLS 1.1/below) in the last 8
    // bytes of `server_random` is a TLS-1.3-capable server signalling it
    // negotiated a lower version. We offered TLS 1.3 (and maybe
    // 1.2 as well); a 1.3-capable server that reached our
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
    // absence means the server selected TLS 1.2. If we offered that and the
    // sentinel was absent (checked above), this is a genuine 1.2-only
    // server. Without it (pinned 1.3) a non-1.3 selection is unacceptable.
    if !selects_tls13(&sh, Message::ServerHello)? {
        return match offered.round {
            // RFC 8446 §4.1.4: the server "MUST NOT change" its selected
            // version between the HelloRetryRequest and the ServerHello -
            // the HRR's `supported_versions` already committed it to TLS
            // 1.3, so a TLS 1.2 ServerHello after it is a downgrade, not a
            // legitimate 1.2 selection.
            Round::Retried(..) => Err(Fault::VersionAfterRetry.into()),
            Round::First(transcript) if cx.side.config.offers_tls12() => {
                Ok(Progress::HandOff(SentHello {
                    transcript,
                    random: offered.random,
                    suites: offered.suites,
                    groups: offered.groups,
                    schemes: cx.side.config.plan.schemes.clone(),
                    extensions: offered.extensions,
                    signing_seed: offered.signing_seed,
                }))
            }
            Round::First(_) => Err(VersionFault::Tls13NotSelected.into()),
        };
    }

    check_responses(&offered.extensions, &sh.extensions, Message::ServerHello)?;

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
    if !offered.suites.contains(&sh.cipher_suite) {
        return Err(Fault::UnofferedSuite(Message::ServerHello).into());
    }
    // RFC 8446 §4.1.4: a ServerHello following a HelloRetryRequest MUST
    // carry the same cipher_suite the HRR selected - the HRR pinned the
    // transcript hash to that suite, so a switch here is a protocol
    // violation even if the new suite was offered.
    let (suite, mut transcript) = match offered.round {
        Round::Retried(_, pinned) if pinned.suite != sh.cipher_suite => {
            return Err(Fault::SuiteAfterRetry.into());
        }
        Round::Retried(transcript, pinned) => (pinned, transcript),
        Round::First(transcript) => {
            let suite =
                lookup_suite(sh.cipher_suite).ok_or(Fault::SuiteOfTls12(Message::ServerHello))?;
            (suite, transcript.with_alg(suite.hash))
        }
    };

    // The server's key share is the only key exchange there is: without
    // one, RFC 8446 §9.2 calls for `missing_extension`.
    let ks_ext = ext::find(&sh.extensions, ExtensionType::KEY_SHARE).ok_or(Fault::Extension(
        Message::ServerHello,
        ExtensionType::KEY_SHARE,
        ExtensionRule::Missing,
    ))?;
    let (group, server_pub) = ext::parse_server_key_share(ks_ext)?;
    // Only keys in the last ClientHello can complete the exchange.
    let shared = offered.exchange.agree(group, &server_pub)?;
    drop(offered.exchange);
    cx.observed.group = Some(group);

    let mut schedule = KeySchedule::new(suite.id);
    schedule.enter_handshake(&shared);
    transcript.update(message.raw());
    let th = transcript.current_hash();
    let client = Box::new(schedule.client_handshake_traffic_secret(&th));
    let secret = schedule.server_handshake_traffic_secret(&th);
    let server = Box::new(ServerKeys { schedule, secret });

    if let Some(log) = cx.side.config.common.key_log.as_ref() {
        log.log_handshake_secrets(&offered.random, client.as_slice(), server.secret.as_slice());
    }

    cx.records
        .install_handshake_read(Message::ServerHello, server.secret.crypter(), None)?;
    cx.records.set_write(client.crypter());
    cx.records.emit_ccs(); // middlebox compatibility
    cx.records.settle_version();
    cx.observed.suite = Some(suite.id);
    let keyed = Keyed {
        transcript,
        signing_seed: offered.signing_seed,
        random: offered.random,
        extensions: offered.extensions,
        server,
        client,
    };
    let next = ClientState::EncryptedExtensions(Box::new(keyed));
    Ok(Progress::Continue(next))
}

/// Handles a HelloRetryRequest (RFC 8446 §4.1.4): rewrites the transcript
/// with the synthetic `message_hash`, validates the selected group is one
/// we offered, and re-emits ClientHello2 narrowed to that group (echoing
/// any cookie). The real ServerHello is still due.
fn on_hello_retry_request(
    cx: &mut Cx<'_, Client13>,
    offered: Box<Offered>,
    hrr: &ServerHello,
    message: Received<'_>,
) -> Step<Client13> {
    const THIS: Message = Message::HelloRetryRequest;
    // Only one HRR per handshake (RFC §4.1.4: the client MUST abort with
    // unexpected_message if a second one arrives).
    let Round::First(transcript) = offered.round else {
        return Err(Fault::Repeated(THIS).into());
    };

    check_responses(&offered.extensions, &hrr.extensions, THIS)?;

    // RFC 8446 §4.1.4: like the real ServerHello, the HRR MUST echo
    // `legacy_session_id` from the ClientHello verbatim; anything else
    // means the server did not faithfully reflect what we offered -
    // abort with illegal_parameter (mirrors the §4.1.3 check on the
    // real-ServerHello path).
    if !hrr.session_id.is_empty() {
        return Err(Fault::SessionIdEcho(THIS).into());
    }

    // The HRR's cipher_suite must be one we offered.
    if !offered.suites.contains(&hrr.cipher_suite) {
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
    let cookie = hrr
        .extensions
        .iter()
        .find(|(t, _)| *t == ExtensionType::COOKIE)
        .cloned();
    // RFC 8446 §4.2.2: the cookie is echoed verbatim in CH2. Bound it
    // (see `MAX_HRR_COOKIE_LEN`) so a pre-auth peer cannot hand us a
    // cookie no ClientHello could carry.
    if let Some((_, body)) = cookie.as_ref() {
        MAX_HRR_COOKIE_LEN.check(body.len())?;
        let place = THIS.extension(ExtensionType::COOKIE);
        let mut c = Cursor::new(body);
        if c.vec_u16(place)?.is_empty() {
            return Err(place.breaks(FormRule::Empty));
        }
        c.end(place)?;
    }
    if selected_group.is_none() && cookie.is_none() {
        return Err(Fault::EmptyRetry.into());
    }

    let mut exchange = offered.exchange;
    exchange.retry(selected_group)?;

    // RFC 8446 §4.4.1: replace ClientHello1 with its synthetic message_hash.
    let mut transcript = transcript.with_alg(suite.hash);
    transcript.replace_with_message_hash();
    transcript.update(message.raw());

    let Offered {
        random,
        suites,
        groups,
        signing_seed,
        ..
    } = *offered;
    let (hello, extensions) = cx.side.hello(random, &suites, &groups, &exchange, cookie)?;
    send(cx.records, &mut transcript, &hello);
    cx.records.check_write_error()?;
    cx.records.settle_version();
    let group = selected_group.and_then(crate::tls::NamedGroup::from_wire);
    let request = group.map_or(RetryRequest::Cookie, RetryRequest::Group);
    cx.observed.retry = Some(Retry::Received(request));
    let offered = Offered {
        exchange,
        signing_seed,
        random,
        suites,
        groups,
        extensions,
        round: Round::Retried(transcript, suite),
    };
    Ok(Progress::Continue(ClientState::ServerHello(Box::new(
        offered,
    ))))
}

fn on_encrypted_extensions(
    cx: &mut Cx<'_, Client13>,
    mut keyed: Box<Keyed>,
    message: Received<'_>,
) -> Step<Client13> {
    const THIS: Message = Message::EncryptedExtensions;
    message.require(hs_type::ENCRYPTED_EXTENSIONS, Due::EncryptedExtensions)?;
    let common = &cx.side.config.common;
    let EncryptedExtensions(extensions) = EncryptedExtensions::decode(message.body())?;
    check_responses(&keyed.extensions, &extensions, THIS)?;
    let mut alpn = None;
    for (ty, body) in &extensions {
        match *ty {
            // RFC 6066 §3: the acknowledgement is empty.
            ExtensionType::SERVER_NAME => {
                ext::check_empty(body, THIS, *ty)?;
            }
            // The server's own groups are for a later connection (RFC 8446
            // §4.2.7), which we do not use them for.
            ExtensionType::SUPPORTED_GROUPS => {
                ext::parse_supported_groups(body, THIS)?;
            }
            ExtensionType::ALPN => {
                let chosen = super::common::check_alpn(body, &common.alpn_protocols, THIS)?;
                alpn = Some(chosen);
            }
            ExtensionType::RECORD_SIZE_LIMIT => {
                let limit = ext::parse_record_size_limit(body, THIS)?;
                cx.records.set_peer_record_size_limit(limit);
                let ours = common.record_size_limit;
                let ours = ours.ok_or(Error::Internal(InternalFault::MissingRecordSizeLimit))?;
                cx.records.confirm_record_limit(ours)?;
            }
            // `check_responses` lets no other through.
            _ => return Err(Error::Internal(InternalFault::UnreadExtension)),
        }
    }

    cx.observed.alpn = alpn;
    keyed.transcript.update(message.raw());
    let next = ClientState::Certificate(keyed, CertificateAnswer::NotAsked);
    Ok(Progress::Continue(next))
}

fn on_certificate(
    cx: &mut Cx<'_, Client13>,
    mut keyed: Box<Keyed>,
    answer: CertificateAnswer,
    message: Received<'_>,
) -> Step<Client13> {
    let asked = !matches!(answer, CertificateAnswer::NotAsked);
    // mTLS: the server's `CertificateRequest` may precede `Certificate`.
    if message.kind() == hs_type::CERTIFICATE_REQUEST {
        // RFC 8446 §4.3.2: at most one CertificateRequest precedes the
        // server `Certificate` in the handshake flow. A second one here
        // is a protocol violation - reject it like any other unexpected
        // message rather than letting it grow the transcript.
        if asked {
            return Err(Fault::Repeated(Message::CertificateRequest).into());
        }
        let request = super::peer::parse_certificate_request_13(message.body())?;
        let answer = cx.side.config.common.identity.as_ref().and_then(|own| {
            let scheme = own.negotiate(ProtocolVersion::TLSv1_3, &request.signature_algorithms)?;
            Some(CertificateAnswer::Under(scheme, Arc::clone(own)))
        });
        #[cfg(test)]
        cx.side
            .certificate_request
            .extend_from_slice(message.body());
        keyed.transcript.update(message.raw());
        let answer = answer.unwrap_or(CertificateAnswer::Without);
        return Ok(Progress::Continue(ClientState::Certificate(keyed, answer)));
    }
    // Nor a `CompressedCertificate` (RFC 8879): we never offer it.
    let due = if asked {
        Due::Certificate
    } else {
        Due::CertificateOrRequest
    };
    message.require(hs_type::CERTIFICATE, due)?;
    let role = straumr_diagnostics::TlsRole::Client;
    let format = CertificateFormat::Tls13Server;
    let entries = super::peer::certificate_list(message.body(), format, role)?;
    // Staples are kept as they came, with the certificate they came with:
    // only the judgement knows whether and against what they are judged.
    let mut crl: Option<Vec<u8>> = None;
    let mut ocsp: Vec<Option<Vec<u8>>> = Vec::with_capacity(entries.len());
    for (index, extensions) in entries.extensions().enumerate() {
        check_responses(&keyed.extensions, extensions, Message::Certificate)?;
        let mut response = None;
        for (ty, data) in extensions {
            match *ty {
                // RFC 8446 §4.4.2.1 allows an OCSP response on every
                // certificate.
                ExtensionType::STATUS_REQUEST => {
                    let whole = Message::Certificate.extension(*ty);
                    response = Some(ext::parse_certificate_status(data, whole)?);
                }
                ExtensionType::STAPLED_CRL if index == 0 => crl = Some(data.clone()),
                ExtensionType::STAPLED_CRL => return Err(Fault::CrlAboveLeaf.into()),
                // `check_responses` lets no other through.
                _ => return Err(Error::Internal(InternalFault::UnreadExtension)),
            }
        }
        ocsp.push(response);
    }
    // RFC 8446 §4.4.2.4: an empty list from a server is `decode_error`.
    let Some(chain) = CertChain::new(entries.into_chain()) else {
        let list = Message::Certificate.field(Field::Certificates);
        return Err(list.breaks(FormRule::Empty));
    };
    keyed.transcript.update(message.raw());
    let certificates = Box::new(ServerCertificates { chain, ocsp, crl });
    let next = ClientState::CertificateVerify(keyed, answer, certificates);
    Ok(Progress::Continue(next))
}

fn on_finished(
    cx: &mut Cx<'_, Client13>,
    keyed: Keyed,
    answer: CertificateAnswer,
    server: VerifiedServer,
    message: Received<'_>,
) -> Step<Client13> {
    let Keyed {
        mut transcript,
        signing_seed,
        random,
        extensions: _,
        server: mut keys,
        client: handshake,
    } = keyed;
    let server = PeerFinished::tls13(server, &keys.secret, &mut transcript, message)?;
    // The next record has another key, so the Finished must have ended this
    // one. Asked here, before anybody is told the secrets that follow.
    cx.records.require_handshake_boundary(Message::Finished)?;

    // Derive the application traffic secrets over Hash(CH..server
    // Finished).
    keys.schedule.enter_master();
    let th = transcript.current_hash();
    let application = Box::new(keys.schedule.client_application_traffic_secret(&th));
    let read = Box::new(keys.schedule.server_application_traffic_secret(&th));
    let exporter = Box::new(keys.schedule.exporter_master_secret(&th));
    drop(keys);
    if let Some(log) = cx.side.config.common.key_log.as_ref() {
        log.log_application_secrets(
            &random,
            application.as_slice(),
            read.as_slice(),
            exporter.as_slice(),
        );
    }

    // The server writes under its application key from here on, whether or
    // not our own flight has to wait.
    cx.records.install_application(&server, read, None)?;

    let mut tail = Tail {
        transcript,
        handshake,
        application,
        exporter,
        server,
    };
    let (scheme, identity) = match answer {
        CertificateAnswer::NotAsked => return tail.finish(cx),
        // The empty one goes out without a CertificateVerify, and the
        // server's policy decides (RFC 8446 §4.4.2).
        CertificateAnswer::Without => {
            send(cx.records, &mut tail.transcript, &certificate_message(&[]));
            return tail.finish(cx);
        }
        CertificateAnswer::Under(scheme, identity) => (scheme, identity),
    };
    // Built and hashed, but not sent before there is a signature.
    let certificate = certificate_message(identity.chain());
    let th = tail.transcript.hash_with(&certificate);
    let content = certificate_verify_content(false, th.as_slice());
    let flight = Box::new(UnsignedFlight {
        unsigned: Unsigned { scheme, content },
        certificate,
        identity,
        tail,
    });
    if matches!(flight.identity.key(), SigningKey::External { .. }) {
        return Ok(Progress::Continue(ClientState::Signature(flight)));
    }
    // What randomness this takes was reserved with the first hello.
    let signature = sign_client_certificate_verify(
        &flight.identity.key,
        scheme,
        &flight.unsigned.content,
        signing_seed,
        ProtocolVersion::TLSv1_3,
    )?;
    flight.finish(cx, &signature)
}

impl UnsignedFlight {
    /// The only place where our certificate is sent: with the signature that goes with it.
    fn finish(self, cx: &mut Cx<'_, Client13>, signature: &[u8]) -> Step<Client13> {
        let mut tail = self.tail;
        send(cx.records, &mut tail.transcript, &self.certificate);
        let scheme = self.unsigned.scheme;
        let verify = CertificateVerify { scheme, signature }.encode();
        send(cx.records, &mut tail.transcript, &verify);
        tail.finish(cx)
    }
}

impl Tail {
    /// The end of every client flight: the client `Finished`, and our 1-RTT
    /// application key.
    fn finish(self, cx: &mut Cx<'_, Client13>) -> Step<Client13> {
        Established::client13(
            cx.records,
            &self.transcript,
            &self.handshake,
            self.application,
            self.exporter,
            self.server,
        )
        .map(Progress::Complete)
    }
}

impl Observations {
    /// Whether a server has committed itself to TLS 1.3. A HelloRetryRequest does that as a
    /// ServerHello does.
    pub(crate) fn committed_to_tls13(&self) -> bool {
        self.suite.is_some() || self.retry.is_some()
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
