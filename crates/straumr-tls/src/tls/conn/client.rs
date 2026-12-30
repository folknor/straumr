//! The TLS 1.3 client handshake.
//!
//! [`ClientConnection`] drives a full 1-RTT client handshake over the sans-I/O
//! [`ConnectionCore`]: it emits a `ClientHello`, processes the server flight
//! (`ServerHello`, then the encrypted `EncryptedExtensions`, `Certificate`,
//! `CertificateVerify`, `Finished`), authenticates the server, and sends its
//! own `Finished`, after which application data flows under the application
//! traffic keys.

use super::completion::{Established, PeerFinished};
use super::engine::{Branch, Input};
use super::engine::{Cx, Engine, Progress, Received, Side, Step, Unsigned, send};
use super::hello::{Advertisement, Mode, Proposal};
use super::peer::{ServerCertificates, VerifiedServer};
use super::record13::ConnectionCore;
use crate::tls::Offer;
use crate::tls::Role;
use crate::tls::codec::extension as ext;
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, ClientRandom, EncryptedExtensions,
    ExtensionType, ServerHello, SignatureScheme,
};
use crate::tls::crypto::kex::tls13::{ClientExchange, Shares};
use crate::tls::crypto::sign::PreparedSigner;
use crate::tls::crypto::{
    ExporterSecret, KeySchedule, Suite13, TrafficSecret, Transcript, certificate_verify_content,
};
use crate::tls::opts::{ClientCommon, EngineIdentity};
#[cfg(test)]
use crate::tls::{CertChain, FormRule, HandshakeField as Field};
use crate::tls::{
    Error, ExtensionRule, HandshakeMessage as Message, InternalFault, ProtocolFault as Fault,
    ProtocolVersion, ReferenceName, RetryRequest, VersionFault, Versions,
};
#[cfg(test)]
use crate::tls::{RootCertStore, crypto::default_suites};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::rng::CryptoRng;

/// Configuration for a TLS client.
///
/// `pub(crate)`: external users build a [`crate::tls::ClientConfig`], from which
/// [`crate::tls::Connection::client`] makes this one.
#[derive(Clone)]
pub(crate) struct ClientConfig {
    pub(crate) common: Arc<ClientCommon>,
    /// The opening uses this offer both to build the first ClientHello
    /// and to decide which version the server may select.
    pub(crate) plan: Arc<Offer>,
    /// Exercise future-version ClientHello values outside local policy.
    #[cfg(test)]
    pub test_wire_record_limit: Option<u16>,
}

impl ClientConfig {
    #[cfg(test)]
    pub fn trusting(roots: RootCertStore) -> Self {
        let common = ClientCommon {
            verification: crate::tls::trust::VerificationPlan::Builtin {
                roots,
                names: crate::tls::trust::NameCheck::Required,
                extra: None,
            },
            ..Default::default()
        };
        let plan = Offer::of_defaults(&common, Versions::Tls13);
        Self::new(Arc::new(common), Arc::new(plan))
    }

    /// The same with TLS 1.2 beside it.
    #[cfg(test)]
    pub(crate) fn spanning(mut self) -> Self {
        self.plan = Arc::new(Offer::of_defaults(&self.common, Versions::Both));
        self
    }
    pub(crate) fn new(common: Arc<ClientCommon>, plan: Arc<Offer>) -> Self {
        ClientConfig {
            common,
            plan,
            #[cfg(test)]
            test_wire_record_limit: None,
        }
    }
}

/// A TLS 1.3 client connection.
pub(crate) type ClientConnection = Engine<Client13>;

/// What a TLS 1.3 client keeps.
pub(crate) struct Client13 {
    pub(super) common: Arc<ClientCommon>,
    pub(super) server_name: Option<ReferenceName>,
    /// The body of the `CertificateRequest`, of which only one list is of use here.
    #[cfg(test)]
    pub(super) certificate_request: Vec<u8>,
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
    prepared_signer: Option<PreparedSigner>,
    offer: Advertisement,
    pub(super) round: Round,
    plan: Arc<Offer>,
}

/// Which hello the server has to answer.
pub(super) enum Round {
    First(
        Transcript<()>,
        ClientExchange,
        super::opening::First<ServerHello>,
    ),
    /// RFC 8446 section 4.1.4 pins the suite even on a cookie-only retry.
    Retried(Transcript, Suite13, Shares, RetryRequest),
}

/// The ServerHello fixed the keys of the handshake.
pub(crate) struct Keyed {
    exchange: super::completion::Exchange,
    pub(super) transcript: Transcript,
    prepared_signer: Option<PreparedSigner>,
    pub(super) offer: Advertisement,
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
#[derive(Clone, Copy)]
pub(crate) enum CertificateAnswer {
    /// There was none.
    NotAsked,
    /// No certificate of ours is configured, or its key signs under nothing on the list. We
    /// say so with an empty `Certificate`.
    Without,
    /// Our `CertificateVerify` is under this, which is on the list as RFC 8446 §4.4.3
    /// requires.
    Under(SignatureScheme),
}

/// What is left to complete the handshake once our `CertificateVerify` is out.
struct Tail {
    exchange: super::completion::Exchange,
    transcript: Transcript,
    handshake: Box<TrafficSecret>,
    application: Box<TrafficSecret>,
    exporter: Box<ExporterSecret>,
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

#[cfg(test)]
use crate::tls::codec::{CipherSuite, GroupCode, hs_type};
#[cfg(test)]
use crate::tls::crypto::lookup_suite;
impl ClientConnection {
    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// Reserve entropy for every group in the offer, including possible retries.
    #[cfg(test)]
    pub fn new<R: CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        Self::new_with_offer_inner(
            config,
            server_name,
            rng,
            #[cfg(test)]
            None,
        )
    }

    /// Offers `groups` and shares a key for each.
    #[cfg(test)]
    pub(crate) fn new_with_offer<R: CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[GroupCode],
    ) -> Self {
        Self::new_with_offer_partial_shares(config, server_name, rng, suites, groups, groups)
    }

    /// Like [`new_with_offer`](Self::new_with_offer) but only includes `key_share` entries for
    /// the groups listed in `share_groups` (a subset of `groups`). Lets a test
    /// drive a deployment where the client advertises more groups in
    /// `supported_groups` than it ships shares for - the configuration HRR
    /// exists to fix.
    #[cfg(test)]
    pub(crate) fn new_with_offer_partial_shares<R: CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[GroupCode],
        share_groups: &[GroupCode],
    ) -> Self {
        let mut config = config;
        let plan = Arc::make_mut(&mut config.plan);
        plan.groups = super::fixture_groups(groups);
        plan.first_shares = super::fixture_groups(share_groups);
        plan.cipher_suites = suites
            .iter()
            .filter_map(|s| crate::tls::SupportedCipherSuite::from_codepoint(s.codepoint()))
            .collect();
        // Test peers can include signalling values such as TLS_FALLBACK_SCSV.
        Self::new_with_offer_inner(config, server_name, rng, Some(suites.to_vec()))
            .expect("could not build ClientHello")
    }

    #[cfg(test)]
    fn new_with_offer_inner<R: CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        wire_suites: Option<Vec<CipherSuite>>,
    ) -> Result<Self, Error> {
        let plan = Arc::clone(&config.plan);
        let (side, first, hello) = Self::prepare(config, server_name, rng, wire_suites)?;
        let mut io = super::records::RecordBuffers::default();
        io.output
            .plain(crate::tls::ContentType::Handshake, &hello)?;
        Ok(
            Self::opened(side, first, plan, super::opening::First::Fixture, io)
                .before_hello(Role::Client, crate::tls::Versions::Tls13),
        )
    }

    pub(super) fn prepare<R: CryptoRng>(
        config: ClientConfig,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        #[cfg(test)] wire_suites: Option<Vec<CipherSuite>>,
    ) -> Result<(Client13, super::opening::Flight<ClientExchange>, Vec<u8>), Error> {
        let exchange = ClientExchange::new(&config.plan.groups, &config.plan.first_shares, rng)?;
        let mut random = ClientRandom([0; 32]);
        rng.try_fill_bytes(&mut random.0).map_err(Error::Entropy)?;
        let prepared_signer = PreparedSigner::reserve(config.common.identity.as_ref(), rng)?;

        let (hello, offer) = Proposal {
            suites: config.plan.cipher_suites.clone(),
            #[cfg(test)]
            wire_suites,
            groups: config.plan.groups.clone(),
            schemes: config.plan.signature_schemes.clone(),
            advice: &config.plan.advice,
            common: &config.common,
            name: server_name.as_ref(),
            mode: Mode::Modern {
                versions: config.plan.versions,
                shares: exchange.extension(),
                #[cfg(test)]
                limit: config.test_wire_record_limit,
            },
        }
        .encode(random)?;
        let side = Client13 {
            common: config.common,
            server_name,
            #[cfg(test)]
            certificate_request: Vec::new(),
        };
        let mut transcript = Transcript::new();
        transcript.update(&hello);
        Ok((
            side,
            super::opening::Flight {
                prepared_signer,
                offer,
                transcript,
                keys: exchange,
            },
            hello,
        ))
    }

    pub(super) fn opened(
        side: Client13,
        first: super::opening::Flight<ClientExchange>,
        plan: Arc<Offer>,
        reply: super::opening::First<ServerHello>,
        io: super::records::RecordBuffers,
    ) -> Self {
        let offered = Offered {
            prepared_signer: first.prepared_signer,
            offer: first.offer,
            round: Round::First(first.transcript, first.keys, reply),
            plan,
        };
        Engine::at(
            side,
            ConnectionCore::new(Role::Client, io),
            ClientState::ServerHello(Box::new(offered)),
        )
    }
}

impl Side for Client13 {
    type Records = ConnectionCore;
    type State = ClientState;
    #[cfg(feature = "ureq")]
    const ROLE: Role = Role::Client;

    fn peer_alert(state: &ClientState, alert: crate::tls::AlertDescription) -> Error {
        if let ClientState::ServerHello(offer) = state
            && let Round::Retried(_, _, _, request) = &offer.round
        {
            return Error::OfferRefused(crate::tls::OfferRefused::new(
                alert,
                Arc::clone(&offer.plan),
                Some(*request),
            ));
        }
        Error::AlertReceived(alert)
    }

    fn input<'a>(&self, state: &'a ClientState) -> Input<'a> {
        use ClientState::*;
        match state {
            ServerHello(..) => Input::Message(crate::tls::Due::ServerHello),
            EncryptedExtensions(..) => Input::Message(crate::tls::Due::EncryptedExtensions),
            Certificate(_, CertificateAnswer::NotAsked) => {
                Input::CertificateOrRequest(self.common.certificate_message)
            }
            Certificate(..) => Input::CertificateAfterRequest(self.common.certificate_message),
            CertificateVerify(..) => Input::Message(crate::tls::Due::CertificateVerify),
            Finished(..) => Input::Message(crate::tls::Due::Finished),
            Signature(f) => Input::ClientSignature(&f.unsigned),
        }
    }
    fn on_message(
        cx: &mut Cx<'_, Self>,
        state: ClientState,
        message: Received<'_>,
        branch: Branch,
    ) -> Step<Self> {
        match state {
            ClientState::ServerHello(offered) => on_server_hello(cx, offered, message),
            ClientState::EncryptedExtensions(keyed) => on_encrypted_extensions(cx, keyed, message),
            ClientState::Certificate(keyed, answer) => {
                on_certificate(cx, keyed, answer, message, branch)
            }
            ClientState::CertificateVerify(mut keyed, answer, certificates) => {
                let server = certificates.prove13(
                    &cx.side.common,
                    cx.side.server_name.as_ref(),
                    &keyed.offer.schemes,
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
            ClientState::Signature(_) => Err(Error::Internal(InternalFault::HandshakeState)),
        }
    }

    #[cfg(test)]
    fn holds_key_schedule(state: &ClientState) -> bool {
        state.keyed().is_some()
    }

    /// If it is by the key of our leaf, the
    /// certificate, the signature and the rest of the flight go out.
    fn on_signature(cx: &mut Cx<'_, Self>, state: ClientState, signature: &[u8]) -> Step<Self> {
        let ClientState::Signature(flight) = state else {
            return Err(Error::Internal(InternalFault::HandshakeState));
        };
        let Unsigned { scheme, content } = &flight.unsigned;
        flight.identity.check_own_signature(
            *scheme,
            content,
            straumr_crypto::signature::Signature(signature),
        )?;
        cx.records.hold_replies();
        flight.finish(cx, signature)
    }
}

fn on_server_hello(
    cx: &mut Cx<'_, Client13>,
    offered: Box<Offered>,
    message: Received<'_>,
) -> Step<Client13> {
    let Offered {
        round,
        offer,
        prepared_signer,
        plan,
    } = *offered;
    let retried = matches!(round, Round::Retried(..));
    let (sh, suite, mut transcript, shares) = match round {
        Round::First(transcript, exchange, first) => {
            let sh = first.get(message, |body| {
                let sh = ServerHello::decode(body)?;
                server_version(&sh, Versions::Tls13, false)?;
                Ok(sh)
            })?;
            if sh.random == crate::tls::codec::HRR_RANDOM {
                cx.records
                    .require_handshake_boundary(Message::HelloRetryRequest)?;
                let suite = check_hello13(&offer, &sh, Message::HelloRetryRequest)?;
                let flight = super::opening::Flight {
                    transcript,
                    keys: exchange,
                    prepared_signer,
                    offer,
                };
                return on_hello_retry_request(cx, flight, plan, &sh, suite, message);
            }
            let suite = check_hello13(&offer, &sh, Message::ServerHello)?;
            (sh, suite, transcript.with_alg(suite.hash), exchange.sent())
        }
        Round::Retried(transcript, pinned, shares, _) => {
            let sh = ServerHello::decode(message.body())?;
            if sh.random == crate::tls::codec::HRR_RANDOM {
                cx.records
                    .require_handshake_boundary(Message::HelloRetryRequest)?;
                return Err(Fault::Repeated(Message::HelloRetryRequest).into());
            }
            server_version(&sh, Versions::Tls13, true)?;
            let suite = check_hello13(&offer, &sh, Message::ServerHello)?;
            if pinned.id != suite.id {
                return Err(Fault::SuiteAfterRetry.into());
            }
            (sh, suite, transcript, shares)
        }
    };

    // The server's key share is the only key exchange there is: without
    // one, RFC 8446 §9.2 calls for `missing_extension`.
    let ks_ext = ext::find(&sh.extensions, ExtensionType::KEY_SHARE).ok_or(Fault::Extension(
        Message::ServerHello,
        ExtensionType::KEY_SHARE,
        ExtensionRule::Missing,
    ))?;
    let share = ext::parse_server_key_share(ks_ext)?;
    let group = share.group;
    // Only keys in the last ClientHello can complete the exchange.
    let shared = shares.agree(share)?;
    cx.observed.group = Some(group);

    transcript.update(message.raw());
    let th = transcript.current_hash();
    let (schedule, secrets) = KeySchedule::handshake(suite, shared, &th);
    if let Some(log) = cx.side.common.key_log.as_ref() {
        log.log_handshake_secrets(&offer.random(), &secrets);
    }
    let client = Box::new(secrets.client);
    let server = Box::new(ServerKeys {
        schedule,
        secret: secrets.server,
    });
    cx.records
        .install_handshake_read(Message::ServerHello, server.secret.crypter(), None)?;
    cx.records.set_write(client.crypter());
    // Even with our empty legacy session ID, send one dummy CCS for
    // middleboxes after the final ServerHello, including after a retry.
    cx.records.emit_ccs()?;

    cx.observed.suite = Some(suite.id);
    let keyed = Keyed {
        exchange: super::completion::Exchange {
            suite: suite.id,
            group,
            retried,
        },
        transcript,
        prepared_signer,
        offer,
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
    first: super::opening::Flight<ClientExchange>,
    plan: Arc<Offer>,
    hrr: &ServerHello,
    suite: Suite13,
    message: Received<'_>,
) -> Step<Client13> {
    let super::opening::Flight {
        transcript,
        keys: exchange,
        prepared_signer,
        offer,
    } = first;
    // The HRR carries either a `key_share(selected_group)` or a `cookie`
    // (or both). The selected group, if present, must be in our offer.
    let selected_group = ext::find(&hrr.extensions, ExtensionType::KEY_SHARE)
        .map(ext::parse_hrr_key_share)
        .transpose()?;
    // If neither a new group nor a cookie is present, the HRR makes no
    // change and per RFC §4.1.4 the client MUST abort with
    // illegal_parameter (otherwise we'd loop).
    let cookie = ext::retry_cookie(&hrr.extensions)?;
    let exchange = exchange.retry(selected_group)?;
    let request = match (selected_group, cookie.is_some()) {
        (None, false) => return Err(Fault::EmptyRetry.into()),
        (None, true) => RetryRequest::Cookie,
        (Some(group), cookie) => RetryRequest::Group { group, cookie },
    };

    // RFC 8446 §4.4.1: replace ClientHello1 with its synthetic message_hash.
    let mut transcript = transcript.with_alg(suite.hash);
    transcript.replace_with_message_hash();
    transcript.update(message.raw());

    let (hello, offer) = offer.retry(exchange.extension(), cookie)?;
    send(cx.records, &mut transcript, &hello)?;

    cx.observed.retried = true;
    let offered = Offered {
        prepared_signer,
        plan,
        offer,
        round: Round::Retried(transcript, suite, exchange, request),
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
    let EncryptedExtensions(extensions) = EncryptedExtensions::decode(message.body())?;

    let mut alpn = None;
    for entry in ext::Encrypted::read(&extensions, keyed.offer.extensions())? {
        let (kind, ty, body) = entry?;
        match kind {
            // RFC 6066 §3: the acknowledgement is empty.
            ext::Encrypted::ServerName => {
                ext::check_empty(body, THIS, *ty)?;
            }
            // The server's own groups are for a later connection (RFC 8446
            // §4.2.7), which we do not use them for.
            ext::Encrypted::Groups => {
                ext::parse_supported_groups(body, THIS)?;
            }
            ext::Encrypted::Alpn => {
                let chosen = super::common::check_alpn(body, &keyed.offer.alpn, THIS)?;
                alpn = Some(chosen);
            }
            ext::Encrypted::RecordLimit => {
                let limit = ext::parse_record_size_limit(body, THIS)?;
                cx.records.set_peer_record_size_limit(limit);
                let ours =
                    keyed
                        .offer
                        .limit
                        .ok_or(Fault::Extension(THIS, *ty, ExtensionRule::Unasked))?;
                cx.records.confirm_record_limit(ours)?;
            }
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
    branch: Branch,
) -> Step<Client13> {
    // mTLS: the server's `CertificateRequest` may precede `Certificate`.
    if matches!(branch, Branch::Optional) {
        let request = crate::tls::codec::parse_certificate_request_13(message.body())?;
        let answer = cx.side.common.identity.as_ref().and_then(|own| {
            let scheme = own.negotiate(ProtocolVersion::TLSv1_3, &request.signature_algorithms)?;
            Some(CertificateAnswer::Under(scheme))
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
    let certificates = Box::new(ServerCertificates::tls13(
        message.body(),
        keyed.offer.extensions(),
    )?);
    keyed.transcript.update(message.raw());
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
        exchange,
        mut transcript,
        prepared_signer,
        offer,
        server: keys,
        client: handshake,
    } = keyed;
    let server = PeerFinished::tls13(server, &keys.secret, &mut transcript, message)?;
    // The next record has another key, so the Finished must have ended this
    // one. Asked here, before anybody is told the secrets that follow.
    cx.records.require_handshake_boundary(Message::Finished)?;

    // Derive the application traffic secrets over Hash(CH..server
    // Finished).
    let secrets = keys.schedule.application(&transcript.current_hash());
    if let Some(log) = cx.side.common.key_log.as_ref() {
        log.log_application_secrets(&offer.random(), &secrets);
    }
    let exporter = Box::new(secrets.exporter);
    let application = Box::new(secrets.client);
    let read = Box::new(secrets.server);
    // The server writes under its application key from here on, whether or
    // not our own flight has to wait.
    cx.records.install_application(&server, read)?;

    let mut tail = Tail {
        exchange,
        transcript,
        handshake,
        application,
        exporter,
        server,
    };
    let scheme = match answer {
        CertificateAnswer::NotAsked => return tail.finish(cx),
        // The empty one goes out without a CertificateVerify, and the
        // server's policy decides (RFC 8446 §4.4.2).
        CertificateAnswer::Without => {
            send(cx.records, &mut tail.transcript, &certificate_message(None))?;
            return tail.finish(cx);
        }
        CertificateAnswer::Under(scheme) => scheme,
    };
    // Built and hashed, but not sent before there is a signature.
    let signer = prepared_signer.ok_or(InternalFault::MissingSigner)?;
    let identity = Arc::clone(&signer.identity);
    let certificate = certificate_message(Some(identity.chain()));
    let th = tail.transcript.hash_with(&certificate);
    let content = certificate_verify_content(Role::Client, &th);
    let flight = Box::new(UnsignedFlight {
        unsigned: Unsigned { scheme, content },
        certificate,
        identity,
        tail,
    });
    let Some(signature) =
        signer.sign(ProtocolVersion::TLSv1_3, scheme, &flight.unsigned.content)?
    else {
        return Ok(Progress::Continue(ClientState::Signature(flight)));
    };
    flight.finish(cx, &signature)
}

impl UnsignedFlight {
    /// The only place where our certificate is sent: with the signature that goes with it.
    fn finish(self, cx: &mut Cx<'_, Client13>, signature: &[u8]) -> Step<Client13> {
        let mut tail = self.tail;
        send(cx.records, &mut tail.transcript, &self.certificate)?;
        let scheme = self.unsigned.scheme;
        let verify = CertificateVerify { scheme, signature }.encode();
        send(cx.records, &mut tail.transcript, &verify)?;
        tail.finish(cx)
    }
}

impl Tail {
    /// The end of every client flight: the client `Finished`, and our 1-RTT
    /// application key.
    fn finish(self, cx: &mut Cx<'_, Client13>) -> Step<Client13> {
        Established::client13(
            self.exchange,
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

/// RFC 8446 §§4.1.3-4.1.4. Both forms of the server hello have the
/// same version, session echo and suite obligations.
fn check_hello13(
    offer: &Advertisement,
    hello: &ServerHello,
    kind: Message,
) -> Result<Suite13, Error> {
    ext::check_responses(offer.extensions(), &hello.extensions, kind)?;
    if !hello.session_id.is_empty() {
        return Err(Fault::SessionIdEcho(kind).into());
    }
    hello
        .selected(&offer.suites)
        .ok_or(Fault::UnofferedSuite(kind))?
        .tls13()
        .ok_or_else(|| Fault::SuiteOfTls12(kind).into())
}

/// The selected version is explicit even on retry, where 1.2 is closed.
pub(super) fn server_version(
    hello: &ServerHello,
    versions: Versions,
    retried: bool,
) -> Result<ProtocolVersion, Error> {
    if versions == Versions::Tls12 {
        return match ext::find(&hello.extensions, ExtensionType::SUPPORTED_VERSIONS) {
            None => Ok(ProtocolVersion::TLSv1_2),
            Some(_) => Err(VersionFault::ServerHello12Extension.into()),
        };
    }
    let message = if hello.random == crate::tls::codec::HRR_RANDOM {
        Message::HelloRetryRequest
    } else {
        Message::ServerHello
    };
    // Check both downgrade markers before allowing a TLS 1.2 selection.
    let tail = &hello.random.0[24..];
    if tail == crate::tls::codec::DOWNGRADE_SENTINEL_TLS12
        || tail == crate::tls::codec::DOWNGRADE_SENTINEL_TLS11_OR_BELOW
    {
        return Err(Fault::DowngradeSentinel.into());
    }
    match ext::find(&hello.extensions, ExtensionType::SUPPORTED_VERSIONS) {
        Some(body) => ext::parse_selected_version(body, message).map(|()| ProtocolVersion::TLSv1_3),
        None if retried => Err(Fault::VersionAfterRetry.into()),
        None if message == Message::HelloRetryRequest => {
            Err(VersionFault::RetryWithoutVersion.into())
        }
        None if versions == Versions::Both => Ok(ProtocolVersion::TLSv1_2),
        None => Err(VersionFault::Tls13NotSelected.into()),
    }
}

/// Our `Certificate`: `chain`, or the empty one that says there is none.
fn certificate_message(chain: Option<&crate::tls::CertChain>) -> Vec<u8> {
    CertificateList::encode(chain, CertificateFormat::Tls13(Role::Client), |_| {
        Vec::new()
    })
}

#[cfg(test)]
mod tests;
