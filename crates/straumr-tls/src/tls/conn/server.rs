//! The TLS 1.3 server handshake.
//!
//! [`ServerConnection`] consumes a `ClientHello`, selects a cipher suite and
//! key-exchange group, and emits the server flight (`ServerHello`, then the
//! encrypted `EncryptedExtensions`, `Certificate`, `CertificateVerify`,
//! `Finished`). It then verifies the client's `Finished` and switches to the
//! application traffic keys.

use super::completion::{Established, PeerFinished};
use super::engine::{
    Cx, Engine, Progress, Received, RecordLayer, Retry, Side, Step, Unsigned, send,
};
use super::peer::{CertificateRequested, ClientAnswer, ClientIdentity, Demand, JudgedClient};
use super::record13::ConnectionCore;
use super::records::RecordBuffers;
#[cfg(test)]
use crate::tls::codec::CipherSuite;
use crate::tls::codec::extension as ext;
use crate::tls::codec::offer::{DecodedHello, OfferedHello};
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, ClientHello, EncryptedExtensions,
    ExtensionType, Finished, HRR_RANDOM, NamedGroup, Random, ServerHello, SignatureScheme, hs_type,
};
use crate::tls::config::AlpnList;
use crate::tls::crypto::{
    KeySchedule, Secret, SuiteParams, TrafficSecret, Transcript, certificate_verify_content, kex,
};
use crate::tls::limits::REJECTED_EARLY_DATA_BUDGET;
use crate::tls::plan::{CertificateRequestPlan, ServerPlan};
use crate::tls::{
    CertificateMessageLimit, Due, Error, ExtensionRule, HandshakeField as Field,
    HandshakeMessage as Message, Negotiated, ProtocolFault as Fault, ProtocolVersion, SigningKey,
    VersionFault,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(test)]
use straumr_crypto::ec::EcdsaPrivateKey;
#[cfg(test)]
use straumr_crypto::ec::X25519PrivateKey;
#[cfg(test)]
use straumr_crypto::ec::{CurveId, EcdhPrivateKey};
use straumr_crypto::rng::{CryptoRng, RngCore};
#[cfg(test)]
use straumr_crypto::rsa::RsaPrivateKey;

/// Configuration for a TLS server: a certificate chain and its signing key.
///
/// `pub(crate)`: external users build a [`crate::tls::ServerConfig`], which makes this
/// one for the connections of [`crate::tls::Connection::server`].
pub(crate) struct ServerConfig {
    pub(crate) common: Arc<crate::tls::opts::ServerCommon>,
    identity: Arc<crate::tls::opts::EngineIdentity>,
    /// The DER-encoded CRL to staple on an X.509 leaf for a client that asks
    /// for one (this crate's private extension `STAPLED_CRL`).
    /// The `build` of the configuration made sure that a client can read it and that it
    /// fits.
    pub(crate) stapled_crl: Option<Vec<u8>>,
    /// See the field of the same name in the settings of [`crate::tls::ServerConfig`].
    #[cfg(test)]
    pub(crate) chain_ocsp_responses: Vec<Option<Vec<u8>>>,
    /// Key-exchange groups this server accepts, in its preference order, as
    /// its plan has them. The first one the client supports
    /// is used. If the client sent no share for it, the server asks for one
    /// with a HelloRetryRequest (RFC 8446 §4.1.4) rather than take a worse
    /// group. With none in common the handshake fails.
    pub(crate) groups: Vec<NamedGroup>,
    /// Supported suites in server preference order, resolved once at configuration.
    pub(crate) cipher_suites: Vec<SuiteParams>,
    /// What is asked of a client that has to authenticate.
    pub(crate) request: CertificateRequestPlan,
}

impl ServerConfig {
    #[cfg(test)]
    pub(crate) fn with_groups(mut self, groups: Vec<NamedGroup>) -> Self {
        self.groups = groups;
        self
    }

    #[cfg(test)]
    pub(crate) fn from_key(cert_chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        let identity = crate::tls::opts::EngineIdentity::from_key(
            crate::tls::CertChain::new(cert_chain).unwrap(),
            key,
        );
        let plan = ServerPlan::of_defaults(crate::tls::Versions::Tls13);
        Self::new(Arc::default(), Arc::new(identity), &plan, None, Vec::new())
    }

    /// The groups and suites are those of the `plan` and never a default: a server whose
    /// policy is narrower would accept what that leaves out.
    pub(crate) fn new(
        common: Arc<crate::tls::opts::ServerCommon>,
        identity: Arc<crate::tls::opts::EngineIdentity>,
        plan: &ServerPlan,
        stapled_crl: Option<Vec<u8>>,
        #[cfg(test)] chain_ocsp_responses: Vec<Option<Vec<u8>>>,
    ) -> Self {
        ServerConfig {
            request: CertificateRequestPlan::new(
                ProtocolVersion::TLSv1_3,
                &common.signature_policy,
                &common.issuer_policy,
            ),
            common,
            identity,
            stapled_crl,
            #[cfg(test)]
            chain_ocsp_responses,

            groups: crate::tls::groups::wire(&plan.groups),
            cipher_suites: plan.suites(ProtocolVersion::TLSv1_3),
        }
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with an
    /// RSA private `key` (RSA-PSS: `rsa_pss_rsae_*` when the leaf
    /// certifies the key as `rsaEncryption`, `rsa_pss_pss_*` when as
    /// `id-RSASSA-PSS`).
    #[cfg(test)]
    pub fn with_rsa(cert_chain: Vec<Vec<u8>>, key: RsaPrivateKey) -> Self {
        Self::from_key(cert_chain, SigningKey::Rsa(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with an
    /// ECDSA private `key` (the scheme follows the key's curve).
    #[cfg(test)]
    pub fn with_ecdsa(cert_chain: Vec<Vec<u8>>, key: EcdsaPrivateKey) -> Self {
        Self::from_key(cert_chain, SigningKey::Ecdsa(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) whose
    /// `CertificateVerify` is signed out-of-band by the caller. `schemes` are
    /// the IANA `SignatureScheme` code points the external key can produce,
    /// most-preferred first. See [`SigningKey::External`].
    #[cfg(test)]
    pub fn with_external(cert_chain: Vec<Vec<u8>>, schemes: Vec<SignatureScheme>) -> Self {
        Self::from_key(cert_chain, SigningKey::External { schemes })
    }

    #[cfg(test)]
    /// Staples `crl_der` for a client that asks for a CRL.
    pub fn with_stapled_crl(mut self, crl_der: Vec<u8>) -> Self {
        self.stapled_crl = Some(crl_der);
        self
    }

    /// No overlap with the client offer aborts the certificate handshake.
    fn negotiate_sig_scheme(&self, offered: &[SignatureScheme]) -> Option<SignatureScheme> {
        self.identity.negotiate(ProtocolVersion::TLSv1_3, offered)
    }
}

/// A TLS 1.3 server connection.
pub(crate) type ServerConnection<R> = Engine<Server13<R>>;

/// What a TLS 1.3 server keeps. `rng` supplies the server
/// random, the ephemeral key share, and (for RSA) the PSS salt.
pub(crate) struct Server13<R> {
    pub(super) config: Arc<ServerConfig>,
    rng: R,
    #[cfg(test)]
    server_secret: Option<TrafficSecret>,
    /// Which our `CertificateVerify` was signed under.
    #[cfg(test)]
    pub(super) signed_under: Option<SignatureScheme>,
}

/// The server handshake progress, by what is due.
pub(crate) enum ServerState {
    /// The hello can have been read already, to find its version. It is the message that comes
    /// first.
    ClientHello(AlpnList, Option<Box<DecodedHello>>),
    /// After our HelloRetryRequest.
    SecondHello(Box<Asked>),
    /// The flight is out through our Certificate, and the caller owes us the signature of our
    /// `CertificateVerify`.
    Signature(Box<UnsignedFlight>),
    /// mTLS: after our Finished, the client's `Certificate` is due.
    ClientCertificate(Box<Flown>, CertificateRequested),
    /// Skipped if the client had none to show.
    ClientCertificateVerify(Box<Flown>, JudgedClient),
    ClientFinished(Box<Flown>, ClientIdentity),
}

/// What the second hello is held to.
pub(crate) struct Asked {
    /// `message_hash(Hash(CH1)) || HRR` (RFC 8446 §4.4.1).
    transcript: Transcript,
    suite: SuiteParams,
    pub(super) group: NamedGroup,
    first: Ch1Immutable,
    /// The second hello is answered from the same protocols.
    alpn: AlpnList,
}

/// What a flight goes on with behind our Certificate.
struct Signing {
    transcript: Transcript,
    /// ClientHello random, for key-log labelling.
    random: Random,
    keys: Box<FlightKeys>,
    /// Client handshake-traffic secret, for the client's Finished.
    client: Box<TrafficSecret>,
    demand: Demand,
}

/// Kept in a box and used where it is, since a secret that is moved away stays behind as well,
/// in a connection that can live long.
struct FlightKeys {
    /// At the handshake stage.
    schedule: KeySchedule,
    /// Server handshake-traffic secret, for our Finished.
    server: TrafficSecret,
}

/// A server flight without its signature.
pub(crate) struct UnsignedFlight {
    unsigned: Unsigned,
    signing: Signing,
}

/// Our Finished is out. What checking the client's needs, and what comes into use with that.
pub(crate) struct Flown {
    transcript: Transcript,
    handshake: Box<TrafficSecret>,
    read: Box<TrafficSecret>,
    /// Our Finished already installed the key from it.
    write: Box<TrafficSecret>,
    exporter: Box<Secret>,
}

/// RFC 8446 §4.1.4. Keep every invariant extension, including unknown
/// ones, in wire order. The key shares may change, but not the place of their
/// extension. We never issue cookies. PSKs are compared though none
/// is ever selected: a client may drop those that do not fit the suite of the
/// retry, but neither add nor reorder any. Ages and binders do change.
struct Ch1Immutable {
    hello: ClientHello,
    identities: Vec<(Vec<u8>, usize)>,
}

impl Ch1Immutable {
    fn from_ch(mut hello: ClientHello, identities: Vec<(Vec<u8>, usize)>) -> Self {
        hello.extensions.retain(|(ty, _)| {
            !matches!(
                *ty,
                ExtensionType::EARLY_DATA | ExtensionType::PRE_SHARED_KEY | ExtensionType::PADDING
            )
        });
        for (ty, body) in &mut hello.extensions {
            if *ty == ExtensionType::KEY_SHARE {
                body.clear();
            }
        }
        Self { hello, identities }
    }

    fn verify_ch2_matches(
        &self,
        retry: &Self,
        early_data: bool,
        hash_len: usize,
    ) -> Result<(), Error> {
        if let Some(field) = first_change(&self.hello, &retry.hello) {
            return Err(Fault::RetryChanged(field).into());
        }
        if early_data {
            return Err(Fault::RetryEarlyData.into());
        }
        // RFC 8446 §4.1.4 permits dropping only incompatible PSKs.
        // Our SHA-256 and SHA-384 suites have distinct binder lengths.
        let mut remaining = retry.identities.iter().peekable();
        for identity in &self.identities {
            if remaining.peek() == Some(&identity) {
                remaining.next();
            } else if identity.1 == hash_len {
                return Err(Fault::RetryPskLost.into());
            }
        }
        if remaining.next().is_some() {
            return Err(Fault::RetryPskLeft.into());
        }
        Ok(())
    }
}

/// The first field in which two hellos differ, or `None` if they are equal. An extension is named
/// if the lists agree on the types as far as that one. Otherwise it is the list that changed.
fn first_change(first: &ClientHello, second: &ClientHello) -> Option<Field> {
    let ClientHello {
        legacy_version,
        random,
        session_id,
        cipher_suites,
        extensions,
    } = first;
    if *legacy_version != second.legacy_version {
        return Some(Field::LegacyVersion);
    }
    if *random != second.random {
        return Some(Field::Random);
    }
    if *session_id != second.session_id {
        return Some(Field::SessionId);
    }
    if *cipher_suites != second.cipher_suites {
        return Some(Field::CipherSuites);
    }
    let pairs = extensions.iter().zip(&second.extensions);
    let changed = pairs.clone().find(|(old, new)| old != new);
    match changed {
        Some(((old, _), (new, _))) if old == new => Some(Field::Extension(*new)),
        Some(_) => Some(Field::Extensions),
        None if extensions.len() != second.extensions.len() => Some(Field::Extensions),
        None => None,
    }
}

#[cfg(test)]
mod retry_tests;

impl<R: RngCore + CryptoRng> ServerConnection<R> {
    /// Creates a server awaiting a `ClientHello`.
    /// The configuration is shared, unchanged, by every connection built
    /// from the same `Arc`. It selects from the protocols of `alpn`.
    pub(crate) fn awaiting(config: Arc<ServerConfig>, alpn: AlpnList, rng: R) -> Self {
        Self::reading(config, alpn, rng, RecordBuffers::default(), None)
    }

    /// One that has no protocols to select from.
    #[cfg(test)]
    pub fn new(config: impl Into<Arc<ServerConfig>>, rng: R) -> Self {
        Self::awaiting(config.into(), AlpnList::of(&[]), rng)
    }

    /// [`awaiting`](Self::awaiting), for a ClientHello that was read before its version was
    /// known.
    pub(crate) fn opened(
        config: Arc<ServerConfig>,
        alpn: AlpnList,
        rng: R,
        opened: super::Opened,
    ) -> Self {
        let hello = Some(Box::new(opened.offer));
        Self::reading(config, alpn, rng, opened.io, hello)
    }

    fn reading(
        config: Arc<ServerConfig>,
        alpn: AlpnList,
        rng: R,
        io: RecordBuffers,
        hello: Option<Box<DecodedHello>>,
    ) -> Self {
        let side = Server13 {
            config,
            rng,
            #[cfg(test)]
            server_secret: None,
            #[cfg(test)]
            signed_under: None,
        };
        let state = ServerState::ClientHello(alpn, hello);
        Engine::at(side, ConnectionCore::new_server(io), state)
    }

    /// Test hook: the server handshake traffic secret, for KAT comparison.
    #[cfg(test)]
    pub(crate) fn server_handshake_traffic_secret(&self) -> Option<&TrafficSecret> {
        self.side.server_secret.as_ref()
    }
}

impl<R: RngCore + CryptoRng> Side for Server13<R> {
    type Records = ConnectionCore;
    type State = ServerState;
    type Handoff = core::convert::Infallible;
    #[cfg(feature = "ureq")]
    const IS_CLIENT: bool = false;

    fn certificate_due(&self, state: &ServerState) -> Option<CertificateMessageLimit> {
        match state {
            ServerState::ClientCertificate(_, requested) => Some(requested.limit()),
            _ => None,
        }
    }

    /// The client has said all that it can before our Finished.
    fn hears(state: &ServerState) -> bool {
        !matches!(state, ServerState::Signature(_))
    }

    fn on_message(cx: &mut Cx<'_, Self>, state: ServerState, message: Received<'_>) -> Step<Self> {
        match state {
            ServerState::ClientHello(alpn, read) => on_client_hello(cx, alpn, read, None, message),
            ServerState::SecondHello(asked) => {
                let alpn = asked.alpn.clone();
                on_client_hello(cx, alpn, None, Some(asked), message)
            }
            ServerState::Signature(_) => Err(Fault::BeforeServerFinished(message.name()).into()),
            ServerState::ClientCertificate(mut flown, requested) => {
                let format = CertificateFormat::Tls13Client;
                let answer = requested.receive(format, &mut flown.transcript, message)?;
                Ok(Progress::Continue(match answer {
                    ClientAnswer::Nothing(client) => ServerState::ClientFinished(flown, client),
                    ClientAnswer::Shown(client) => {
                        ServerState::ClientCertificateVerify(flown, client)
                    }
                }))
            }
            ServerState::ClientCertificateVerify(mut flown, client) => {
                let offered = &cx.side.config.request.schemes;
                let client = client.prove13(offered, &mut flown.transcript, message)?;
                cx.observed.peer_signature_scheme = client.scheme();
                Ok(Progress::Continue(ServerState::ClientFinished(
                    flown, client,
                )))
            }
            ServerState::ClientFinished(flown, client) => {
                let Flown {
                    mut transcript,
                    handshake,
                    read,
                    write,
                    exporter,
                } = *flown;
                let client = PeerFinished::tls13(client, &handshake, &mut transcript, message)?;
                Established::server13(cx.records, read, write, exporter, client)
                    .map(Progress::Complete)
            }
        }
    }

    /// RFC 8446 §4.6: only `KeyUpdate` is accepted from the client. Anything else, including
    /// post-handshake `Certificate` / `CertificateVerify`, is unexpected.
    fn on_post_handshake(records: &mut ConnectionCore, message: Received<'_>) -> Result<(), Error> {
        match message.kind() {
            hs_type::KEY_UPDATE => records.receive_key_update(message.body()),
            _ => Err(Fault::AfterFinished(message.name()).into()),
        }
    }

    fn unsigned(state: &ServerState) -> Option<&Unsigned> {
        match state {
            ServerState::Signature(flight) => Some(&flight.unsigned),
            _ => None,
        }
    }

    fn on_signature(cx: &mut Cx<'_, Self>, state: ServerState, signature: &[u8]) -> Step<Self> {
        let ServerState::Signature(flight) = state else {
            return Err(Error::InappropriateState);
        };
        let Unsigned { scheme, content } = &flight.unsigned;
        let identity = &cx.side.config.identity;
        identity.check_own_signature(*scheme, content, signature)?;
        // One that had begun was refused at its first byte.
        debug_assert!(cx.records.io.hs_pending.is_empty());
        flight.signing.finish(cx, *scheme, signature)
    }
}

/// Handles a ClientHello, which is the second one if we `asked` for that. `read` is what is in
/// the message, if that was read before.
fn on_client_hello<R: RngCore + CryptoRng>(
    cx: &mut Cx<'_, Server13<R>>,
    protocols: AlpnList,
    read: Option<Box<DecodedHello>>,
    asked: Option<Box<Asked>>,
    message: Received<'_>,
) -> Step<Server13<R>> {
    message.require(hs_type::CLIENT_HELLO, Due::ClientHello)?;
    cx.records
        .require_handshake_boundary(Message::ClientHello)?;
    let offer = match read {
        Some(offer) => *offer,
        None => DecodedHello::decode(message.body())?,
    };
    let config = Arc::clone(&cx.side.config);
    let ch = &offer.hello;
    let fields = OfferedHello::parse(ch);
    let missing = |ty| Fault::Extension(Message::ClientHello, ty, ExtensionRule::Missing);
    let early_data = fields.early_data()?;
    // RFC 8446 §5: from the first ClientHello on, a peer in middlebox-
    // compatibility mode may send a dummy change_cipher_spec (it does so
    // right after CH2 following an HRR); drop those until its Finished.
    cx.records.hello_received();

    // RFC 8446 §4.1.4: CH2 after HRR must echo CH1 unmodified except for
    // the narrow list of permitted edits (key_share narrowed to the
    // requested group, early_data removed, PSKs trimmed and their binders
    // recomputed, optional padding). Any drift kills the handshake with
    // `illegal_parameter`. This comes before the order of the extensions is checked.
    if let Some(asked) = &asked {
        // CH1 necessarily had key_share for us to request a retry.
        if !fields.has_shares() {
            return Err(missing(ExtensionType::KEY_SHARE).into());
        }
        let retry = Ch1Immutable::from_ch(ch.clone(), fields.identities()?);
        let hash_len = asked.suite.hash.output_len();
        asked
            .first
            .verify_ch2_matches(&retry, early_data, hash_len)?;
    }
    fields.check_psk_order()?;
    // Only CH1 can lead to a snapshot.
    let identities = if asked.is_some() {
        Vec::new()
    } else {
        fields.identities()?
    };
    if !offer.offers_tls13()? {
        return Err(VersionFault::NoTls13Offered.into());
    }

    // The second hello has the same suites, so the choice stands.
    let suite = match &asked {
        Some(asked) => asked.suite,
        None => super::choose_suite(
            &config.cipher_suites,
            |sp| sp.suite,
            &ch.cipher_suites,
            config.common.prefer_client_order,
        )
        .ok_or(Error::NothingInCommon(Negotiated::CipherSuite))?,
    };

    offer.check_legacy13()?;
    // A well-formed PSK-only offer leaves this certificate server
    // with no key exchange.
    let exchange = fields
        .key_exchange13()?
        .ok_or(Error::NothingInCommon(Negotiated::PskOnly))?;
    // The client must accept a signature scheme our key can produce. For an
    // external key this picks the first advertised scheme the client
    // offered; for an in-process key it is the key's fixed scheme.
    // RFC 8446 §4.2.3: a server authenticating with a certificate MUST
    // abort with `missing_extension` when `signature_algorithms` is
    // absent, which a client that counts on its PSK may do.
    let offered = fields
        .signatures()?
        .ok_or(missing(ExtensionType::SIGNATURE_ALGORITHMS))?;
    let scheme = config
        .negotiate_sig_scheme(&offered)
        .ok_or(Error::NothingInCommon(Negotiated::SignatureScheme))?;

    cx.observed.server_name = fields.server_name()?;
    let alpn = super::common::select_alpn(
        fields.alpn()?.as_deref(),
        protocols.as_slice(),
        ProtocolVersion::TLSv1_3,
    )?;

    // record_size_limit: parse the peer's advertisement. RFC 8449 §4: a
    // server MUST NOT reject a value above the protocol maximum (the
    // client may be advertising for an extension we don't know); it is
    // clamped to 2^14 + 1 instead.
    if let Some(limit) = fields.record_limit()? {
        cx.records.set_peer_record_size_limit(limit);
    }

    let wants = Wanted {
        // RFC 6066 §8. The shape of the body is checked in any case.
        ocsp: fields.ocsp()?,
        // The code point is private, so without a CRL to staple another
        // program's use of it is none of our business.
        crl: config.stapled_crl.is_some() && fields.crl()?,
        alpn,
    };

    // The group: the best of ours that the client supports, shared or not
    // (RFC 8446 §4.1.1). After a retry it is the one we asked for.
    let shares = exchange.shares;
    let (group, mut transcript, retried) = match asked {
        // CH2 MUST carry exactly one share, for that group (RFC 8446
        // §4.2.8).
        Some(asked) => {
            let [(group, _)] = &shares[..] else {
                return Err(Fault::RetryShareCount.into());
            };
            if *group != asked.group {
                return Err(Fault::RetryShareGroup.into());
            }
            (*group, asked.transcript, true)
        }
        None => {
            let supported = exchange.groups;
            let mut ours = config.groups.iter().copied();
            let group = ours
                .find(|g| supported.contains(g))
                .ok_or(Error::NothingInCommon(Negotiated::Group))?;
            (group, Transcript::new().with_alg(suite.hash), false)
        }
    };
    transcript.update(message.raw());
    // In answer to CH1: CH2 cannot offer early data (see above).
    // RFC 8446 §4.2.10: a client that offers early data is already sending it,
    // right behind its ClientHello, and we have no key for it. A server that
    // declines it has to skip past those records rather than fail on the first
    // one, or every client that resumes elsewhere would be refused here
    // instead of getting its ordinary handshake.
    if early_data {
        cx.records
            .skip_rejected_early_data(REJECTED_EARLY_DATA_BUDGET);
    }
    let Some((_, share)) = shares.iter().find(|(g, _)| *g == group) else {
        let first = Ch1Immutable::from_ch(offer.hello, identities);
        return ask_again(cx, transcript, first, suite, group, protocols);
    };
    let share = (group, &share[..]);
    let signing = start_flight(cx, ch, transcript, suite, share, retried, &wants)?;

    // The signature input is the transcript hash
    // through Certificate.
    let th = signing.transcript.current_hash();
    let content = certificate_verify_content(true, th.as_slice());
    #[cfg(test)]
    {
        cx.side.signed_under = Some(scheme);
    }
    // The caller signs the input. The rest of the flight goes out then.
    if matches!(config.identity.key(), SigningKey::External { .. }) {
        let unsigned = Unsigned { scheme, content };
        let flight = Box::new(UnsignedFlight { unsigned, signing });
        return Ok(Progress::Continue(ServerState::Signature(flight)));
    }
    let signature = config.identity.key.sign(
        ProtocolVersion::TLSv1_3,
        scheme,
        &content,
        Some(&mut cx.side.rng),
    )?;
    signing.finish(cx, scheme, &signature)
}

/// Emits a HelloRetryRequest (RFC 8446 §4.1.4) that asks for a `key_share` of `group`.
/// `transcript` has the first hello.
fn ask_again<R: RngCore + CryptoRng>(
    cx: &mut Cx<'_, Server13<R>>,
    mut transcript: Transcript,
    first: Ch1Immutable,
    suite: SuiteParams,
    group: NamedGroup,
    alpn: AlpnList,
) -> Step<Server13<R>> {
    // RFC 8446 §4.4.1: rewrite the transcript so that subsequent hashes
    // see `message_hash(Hash(CH1)) || HRR || ...`.
    transcript.replace_with_message_hash();
    let session_id = &first.hello.session_id;
    let hrr = ServerHello {
        random: HRR_RANDOM,
        session_id: session_id.clone(),
        cipher_suite: suite.suite,
        extensions: alloc::vec![ext::hrr_key_share(group), ext::server_supported_versions()],
    }
    .encode();
    send(cx.records, &mut transcript, &hrr);
    // RFC 8446 §D.4: right after our first handshake message, which is
    // this one, for a client in middlebox compatibility mode.
    if !session_id.is_empty() {
        cx.records.emit_ccs();
    }
    cx.records.check_write_error()?;
    cx.observed.retry = Some(Retry::Sent);
    cx.observed.suite = Some(suite.id);
    let asked = Asked {
        transcript,
        suite,
        group,
        first,
        alpn,
    };
    Ok(Progress::Continue(ServerState::SecondHello(Box::new(
        asked,
    ))))
}

/// What the client's hello asked for that only our flight answers.
struct Wanted {
    ocsp: bool,
    crl: bool,
    alpn: Option<Vec<u8>>,
}

/// Our flight as far as our Certificate, for the `share` of the client.
fn start_flight<R: RngCore + CryptoRng>(
    cx: &mut Cx<'_, Server13<R>>,
    ch: &ClientHello,
    mut transcript: Transcript,
    suite: SuiteParams,
    (group, share): (NamedGroup, &[u8]),
    retried: bool,
    wants: &Wanted,
) -> Result<Signing, Error> {
    // Server random and ephemeral key share.
    let mut random: Random = [0u8; 32];
    cx.side
        .rng
        .try_fill_bytes(&mut random)
        .map_err(Error::Entropy)?;
    let (server_pub, shared) = kex::tls13::server(group, share, &mut cx.side.rng)?;

    // ServerHello with the selected suite and key share.
    let server_hello = ServerHello {
        random,
        session_id: ch.session_id.clone(),
        cipher_suite: suite.suite,
        extensions: alloc::vec![
            ext::server_key_share(group, &server_pub),
            ext::server_supported_versions(),
        ],
    }
    .encode();

    // Derive handshake traffic secrets over Hash(CH..SH).
    let mut schedule = KeySchedule::new(suite.id);
    schedule.enter_handshake(&shared);
    send(cx.records, &mut transcript, &server_hello);
    // Until ServerHello, the group is only a candidate. The peer's share
    // or our source of randomness can still prevent the exchange.
    cx.observed.group = Some(group);
    cx.observed.suite = Some(suite.id);

    let th = transcript.current_hash();
    let client = Box::new(schedule.client_handshake_traffic_secret(&th));
    let server = schedule.server_handshake_traffic_secret(&th);
    let keys = Box::new(FlightKeys { schedule, server });

    let config = &cx.side.config;
    if let Some(log) = config.common.key_log.as_ref() {
        log.log_handshake_secrets(&ch.random, client.as_slice(), keys.server.as_slice());
    }

    cx.records.set_write(keys.server.crypter());
    let inbound_limit = config.common.record_size_limit;
    let inbound_limit = inbound_limit.filter(|_| cx.records.record_size_limits().0.is_some());
    cx.records
        .install_handshake_read(Message::ClientHello, client.crypter(), inbound_limit)?;
    // Unless it went out behind the HelloRetryRequest.
    if !retried || ch.session_id.is_empty() {
        cx.records.emit_ccs();
    }

    // Encrypted server flight. With mTLS we also emit CertificateRequest
    // after EE (RFC 8446 §4.3.2).
    cx.observed.alpn.clone_from(&wants.alpn);
    let mut extensions = Vec::new();
    if let Some(p) = &wants.alpn {
        extensions.push(ext::alpn_protocols(&[p.as_slice()]));
    }
    if let Some(limit) = inbound_limit {
        extensions.push(ext::record_size_limit(limit.bytes()));
    }
    let extensions = EncryptedExtensions(extensions).encode();
    send(cx.records, &mut transcript, &extensions);
    let demand = Demand::of(&config.common);
    if matches!(demand, Demand::Certificate(_)) {
        let request = config.certificate_request();
        send(cx.records, &mut transcript, &request);
    }
    send(cx.records, &mut transcript, &config.certificate(wants));
    Ok(Signing {
        transcript,
        random: ch.random,
        keys,
        client,
        demand,
    })
}

impl ServerConfig {
    fn certificate(&self, wants: &Wanted) -> Vec<u8> {
        let chain = self.identity.chain();
        CertificateList::encode(chain, CertificateFormat::Tls13Server, |i| {
            let mut extensions = Vec::new();
            // Only the leaf carries staples and only when requested.
            if i == 0
                && wants.ocsp
                && let Some(ocsp) = &self.common.stapled_ocsp_response
            {
                extensions.push((
                    ExtensionType::STATUS_REQUEST,
                    ext::certificate_status_ocsp(ocsp),
                ));
            }
            if i == 0
                && wants.crl
                && let Some(crl) = &self.stapled_crl
            {
                extensions.push((ExtensionType::STAPLED_CRL, crl.clone()));
            }
            #[cfg(test)]
            if let Some(Some(ocsp)) = self.chain_ocsp_responses.get(i) {
                extensions.push((
                    ExtensionType::STATUS_REQUEST,
                    ext::certificate_status_ocsp(ocsp),
                ));
            }
            extensions
        })
    }

    /// RFC 8446 §4.3.2: a `CertificateRequest` with the signature
    /// algorithms we accept. `certificate_request_context` is empty for
    /// handshake (non-post-handshake) authentication.
    fn certificate_request(&self) -> Vec<u8> {
        let request = &self.request;
        let mut extensions = alloc::vec![ext::signature_algorithms_list(&request.schemes)];
        extensions.extend(ext::certificate_schemes(&request.certificate_schemes));
        crate::tls::codec::encode_certificate_request(&extensions)
    }
}

impl Signing {
    /// The rest of the flight, with the `signature` for our `CertificateVerify` (RFC 8446
    /// §4.4.3): that and the server `Finished`. The 1-RTT application secrets come from
    /// `Hash(CH..server Finished)`, and we write under ours from here on.
    fn finish<R: RngCore + CryptoRng>(
        self,
        cx: &mut Cx<'_, Server13<R>>,
        scheme: SignatureScheme,
        signature: &[u8],
    ) -> Step<Server13<R>> {
        let Self {
            mut transcript,
            random,
            mut keys,
            client: handshake,
            demand,
        } = self;
        let verify = CertificateVerify { scheme, signature }.encode();
        send(cx.records, &mut transcript, &verify);
        let data = keys.server.finished_verify_data(&transcript.current_hash());
        let finished = Finished(data.as_slice()).encode();
        send(cx.records, &mut transcript, &finished);
        // The whole flight must be queued before it counts as sent.
        cx.records.check_write_error()?;

        keys.schedule.enter_master();
        let th = transcript.current_hash();
        let read = Box::new(keys.schedule.client_application_traffic_secret(&th));
        let write = Box::new(keys.schedule.server_application_traffic_secret(&th));
        let exporter = Box::new(keys.schedule.exporter_master_secret(&th));
        if let Some(log) = cx.side.config.common.key_log.as_ref() {
            log.log_application_secrets(
                &random,
                read.as_slice(),
                write.as_slice(),
                exporter.as_slice(),
            );
        }
        cx.records.set_write(write.crypter());
        #[cfg(test)]
        {
            cx.side.server_secret = Some(keys.server.clone());
        }
        let flown = Box::new(Flown {
            transcript,
            handshake,
            read,
            write,
            exporter,
        });
        // mTLS: expect Certificate next instead of Finished.
        Ok(Progress::Continue(match demand {
            Demand::Nobody(client) => ServerState::ClientFinished(flown, client),
            Demand::Certificate(requested) => ServerState::ClientCertificate(flown, requested),
        }))
    }
}

#[cfg(test)]
mod tests;
