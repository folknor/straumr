//! The TLS 1.2 server handshake (RFC 5246) - ECDHE-AEAD.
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

use super::completion::{Established, PeerFinished};
use super::engine::{Cx, Engine, Progress, Received, RecordLayer, Side, Step, send};
use super::keys12::{Hello12, Keys12};
use super::peer::{CertificateRequested, ClientAnswer, ClientIdentity, Demand, JudgedClient};
use super::record12::Records12;
use super::records::RecordBuffers;
use crate::tls::codec::extension as ext;
use crate::tls::codec::handshake12::{
    CertificateRequest12, ClientKeyExchange, ServerHelloDone, ServerKeyExchange, signed_message,
};
use crate::tls::codec::offer::{DecodedHello, OfferedHello};
use crate::tls::codec::{
    CertificateFormat, CertificateList, CipherSuite, ExtensionType, NamedGroup, Random,
    ServerHello, SignatureScheme, hs_type,
};
use crate::tls::config::AlpnList;
use crate::tls::crypto::aead12::RecordCrypter12;
use crate::tls::crypto::kex::ecdhe::{Curve, EcdheKey};
#[cfg(test)]
use crate::tls::crypto::sign::LeafRsaForm;
use crate::tls::crypto::{SigKind, SuiteParams, Transcript};
use crate::tls::plan::{CertificateRequestPlan, ServerPlan};
use crate::tls::{
    CertificateMessageLimit, Due, Error, HandshakeMessage as Message, Negotiated,
    ProtocolFault as Fault, ProtocolVersion, SigningKey,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(test)]
use straumr_crypto::ec::EcdsaPrivateKey;
use straumr_crypto::rng::{CryptoRng, RngCore};
#[cfg(test)]
use straumr_crypto::rsa::RsaPrivateKey;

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
        match self.identity.key() {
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

/// A TLS 1.2 server connection.
pub(crate) type ServerConnection12<R> = Engine<Server12<R>>;

/// What a TLS 1.2 server keeps. `rng` supplies the server
/// random, the ephemeral key share, and (for RSA-PSS) the salt.
pub(crate) struct Server12<R> {
    pub(super) config: Arc<ServerConfig12>,
    rng: R,
    /// Test-only: when `true`, the server pretends it does NOT support
    /// EMS - it ignores the client's offer and never echoes the
    /// extension. Lets the loopback tests drive the legacy fallback
    /// derivation against an EMS-offering client.
    #[cfg(test)]
    force_no_ems: bool,
}

/// The server handshake progress, by what is due.
pub(crate) enum ServerState12 {
    /// The hello can have been read already, to find its version. It is the message that comes
    /// first.
    ClientHello(AlpnList, Option<Box<DecodedHello>>),
    /// mTLS only: after our `ServerHelloDone`, the client's first message
    /// MUST be `Certificate` (RFC 5246 §7.3).
    ClientCertificate(Box<Exchanging12>, CertificateRequested),
    ClientKeyExchange(Box<Exchanging12>, ClientAnswer),
    /// Only if the client showed a certificate. Until it has proved that this is its own no
    /// `ChangeCipherSpec` is in turn, so the keys are still here.
    CertificateVerify(Box<Keyed12>, Box<RecordCrypter12>, JudgedClient),
    /// The client's `ChangeCipherSpec` and its encrypted Finished are due.
    Finished(Box<Keyed12>, ClientIdentity),
}

/// Our flight is out, and our half of the key exchange with it.
pub(crate) struct Exchanging12 {
    hello: Hello12,
    transcript: Transcript,
    own: EcdheKey,
}

/// The keys are derived.
pub(crate) struct Keyed12 {
    keys: Box<Keys12>,
    transcript: Transcript,
    /// Ours, until our own `ChangeCipherSpec`.
    write: Box<RecordCrypter12>,
}

impl<R: RngCore + CryptoRng> ServerConnection12<R> {
    /// Creates a server awaiting a `ClientHello`.
    /// The configuration is shared, unchanged, by every connection built
    /// from the same `Arc`. It selects from the protocols of `alpn`.
    pub(crate) fn awaiting(config: Arc<ServerConfig12>, alpn: AlpnList, rng: R) -> Self {
        Self::reading(config, alpn, rng, RecordBuffers::default(), None)
    }

    /// One that has no protocols to select from.
    #[cfg(test)]
    pub fn new(config: impl Into<Arc<ServerConfig12>>, rng: R) -> Self {
        Self::awaiting(config.into(), AlpnList::of(&[]), rng)
    }

    /// [`awaiting`](Self::awaiting), for a ClientHello that was read before its version was
    /// known.
    pub(crate) fn opened(
        config: Arc<ServerConfig12>,
        alpn: AlpnList,
        rng: R,
        opened: super::Opened,
    ) -> Self {
        let hello = Some(Box::new(opened.offer));
        Self::reading(config, alpn, rng, opened.io, hello)
    }

    fn reading(
        config: Arc<ServerConfig12>,
        alpn: AlpnList,
        rng: R,
        io: RecordBuffers,
        hello: Option<Box<DecodedHello>>,
    ) -> Self {
        let side = Server12 {
            config,
            rng,
            #[cfg(test)]
            force_no_ems: false,
        };
        let state = ServerState12::ClientHello(alpn, hello);
        Engine::at(side, Records12::of_server(io), state)
    }

    #[cfg(test)]
    pub(crate) fn force_no_ems_for_test(&mut self) {
        self.side.force_no_ems = true;
    }
}

impl<R: RngCore + CryptoRng> Side for Server12<R> {
    type Records = Records12;
    type State = ServerState12;
    type Handoff = core::convert::Infallible;
    #[cfg(feature = "ureq")]
    const IS_CLIENT: bool = false;

    fn certificate_due(&self, state: &ServerState12) -> Option<CertificateMessageLimit> {
        match state {
            ServerState12::ClientCertificate(_, requested) => Some(requested.limit()),
            _ => None,
        }
    }

    fn on_message(
        cx: &mut Cx<'_, Self>,
        state: ServerState12,
        message: Received<'_>,
    ) -> Step<Self> {
        refuse_hello_request(message)?;
        match state {
            ServerState12::ClientHello(alpn, read) => on_client_hello(cx, &alpn, read, message),
            ServerState12::ClientCertificate(mut exchanging, requested) => {
                let format = CertificateFormat::Tls12;
                let answer = requested.receive(format, &mut exchanging.transcript, message)?;
                let next = ServerState12::ClientKeyExchange(exchanging, answer);
                Ok(Progress::Continue(next))
            }
            ServerState12::ClientKeyExchange(exchanging, client) => {
                on_client_key_exchange(cx, *exchanging, client, message)
            }
            ServerState12::CertificateVerify(mut keyed, read, client) => {
                let offered = &cx.side.config.request.schemes;
                let client = client.prove12(offered, &mut keyed.transcript, message)?;
                cx.observed.peer_signature_scheme = client.scheme();
                cx.records.expect_change(read)?;
                Ok(Progress::Continue(ServerState12::Finished(keyed, client)))
            }
            ServerState12::Finished(keyed, client) => {
                let Keyed12 {
                    keys,
                    mut transcript,
                    write,
                } = *keyed;
                let client =
                    PeerFinished::tls12(client, &keys, cx.records, &mut transcript, message)?;
                Established::server12(cx.records, transcript, keys, write, client)
                    .map(Progress::Complete)
            }
        }
    }

    /// This server never renegotiates.
    fn on_post_handshake(records: &mut Records12, message: Received<'_>) -> Result<(), Error> {
        refuse_hello_request(message)?;
        match message.kind() {
            hs_type::CLIENT_HELLO => records.decline_renegotiation(),
            _ => Err(Fault::AfterFinished(message.name()).into()),
        }
    }
}

/// RFC 5246 §7.4.1.1: `HelloRequest` is server-emitted only. A client
/// that sends one to us is misbehaving - reject in every state.
fn refuse_hello_request(message: Received<'_>) -> Result<(), Error> {
    if message.kind() == hs_type::HELLO_REQUEST {
        return Err(Fault::HelloRequestFromClient.into());
    }
    Ok(())
}

/// What the client's hello asked for that our flight answers.
struct Wanted12 {
    /// RFC 5746 §3.6: echo `renegotiation_info` iff the peer signalled
    /// secure renegotiation.
    renegotiation: bool,
    /// It sent `ec_point_formats`.
    formats: bool,
    /// It sent a `record_size_limit`.
    limit: bool,
    /// RFC 6066 §8: it offered `status_request`, and there is a staple. The echo in the
    /// ServerHello commits us to follow with a `CertificateStatus`.
    ocsp: bool,
}

fn on_client_hello<R: RngCore + CryptoRng>(
    cx: &mut Cx<'_, Server12<R>>,
    protocols: &AlpnList,
    read: Option<Box<DecodedHello>>,
    message: Received<'_>,
) -> Step<Server12<R>> {
    message.require(hs_type::CLIENT_HELLO, Due::ClientHello)?;
    // RFC 5246 §7.4.1.2: `SessionID<0..32>`. The shared codec rejects a
    // longer one with `decode_error`.
    let offer = match read {
        Some(offer) => *offer,
        None => DecodedHello::decode(message.body())?,
    };
    let ch = &offer.hello;
    let fields = OfferedHello::parse(ch);
    let config = Arc::clone(&cx.side.config);
    let common = &config.common;

    // A version-spanning server can also negotiate TLS 1.3. Its
    // dispatcher chose this engine because the client did not offer it.
    if ch.cipher_suites.contains(&CipherSuite::TLS_FALLBACK_SCSV) && config.supports_tls13 {
        return Err(Error::InappropriateFallback);
    }
    offer.check_version12()?;
    let offered = fields.signatures()?;
    // RFC 8422 §§5.1, 5.3. Both extensions are optional.
    let groups = fields.groups()?;
    let formats = fields.point_formats()?;

    cx.observed.server_name = fields.server_name()?;
    let alpn = super::common::select_alpn(
        fields.alpn()?.as_deref(),
        protocols.as_slice(),
        ProtocolVersion::TLSv1_2,
    )?;

    // record_size_limit (RFC 8449): the client's value bounds what we
    // send; when we echo our own (configured) value it binds what the
    // client sends under the keys this handshake establishes. §4: a
    // server MUST NOT enforce the protocol maximum on the client's value
    // (it may be enabled by an extension or version we do not
    // understand), so it is clamped rather than rejected; only a value
    // below 64 is `illegal_parameter`.
    let limit = fields.record_limit()?;

    let wants = Wanted12 {
        formats,
        limit: limit.is_some(),
        // The shape of the body is checked in any case.
        ocsp: fields.ocsp()? && common.stapled_ocsp_response.is_some(),
        // Through the extension, or through the
        // `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` pseudo-suite (0x00FF), which
        // is what OpenSSL clients before 3.2 send on an initial handshake
        // instead of the extension. A strict client that signalled either
        // way and gets no echo aborts with "unsafe legacy renegotiation
        // disabled".
        renegotiation: fields.renegotiation()?
            || ch
                .cipher_suites
                .contains(&CipherSuite::EMPTY_RENEGOTIATION_INFO_SCSV),
    };

    // RFC 7627 §5.1: client may offer `extended_master_secret`
    // (empty body). When present and well-formed we elect to echo it,
    // switching the master-secret derivation. Modern clients (rustls,
    // BoringSSL, OpenSSL, NSS) require EMS by default.
    let extended = fields.extended_master_secret()?;
    if common.require_extended_master_secret && !extended {
        return Err(Error::ExtendedMasterSecretRequired);
    }
    #[cfg(test)]
    let extended = extended && !cx.side.force_no_ems;

    // First, or a client that has no curve for our certificate and so offers no scheme
    // for it either would be told of the schemes.
    if let (Some(gs), SigningKey::Ecdsa(key)) = (&groups, config.identity.key())
        && !super::peer::admits_signing_curve(gs, key.curve())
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
    let scheme = config.signature_scheme(&offered)?;
    let mut ours = config.groups.iter().copied();
    let group = ours
        .find(|g| groups.as_ref().is_none_or(|gs| gs.contains(g)))
        .ok_or(Error::NothingInCommon(Negotiated::Group))?;
    let sig_kind = config.sig_kind().ok_or(Error::UnsupportedKeyType)?;
    let ours = config.cipher_suites.iter().copied();
    let candidates: Vec<SuiteParams> = ours.filter(|p| p.sig_kind == Some(sig_kind)).collect();
    let suite = super::choose_suite(
        &candidates,
        |p| p.suite,
        &ch.cipher_suites,
        common.prefer_client_order,
    )
    .ok_or(Error::NothingInCommon(Negotiated::CipherSuite))?;

    // Pin the transcript hash now that we know the suite.
    let mut transcript = Transcript::new().with_alg(suite.hash);
    transcript.update(message.raw());
    cx.records.hello_received();

    // Server random. RFC 8446 §4.1.3: embed the `DOWNGRD\x01` downgrade
    // sentinel ONLY when this deployment is TLS-1.3-capable (a
    // version-spanning server that negotiated down to 1.2). A pinned 1.2
    // server must NOT set it, or 1.3-capable clients abort the handshake.
    let mut server_random: Random = [0u8; 32];
    cx.side
        .rng
        .try_fill_bytes(&mut server_random)
        .map_err(Error::Entropy)?;
    if config.supports_tls13 {
        apply_downgrade_sentinel(&mut server_random);
    }

    let hello = Hello12 {
        suite,
        client_random: ch.random,
        server_random,
        extended,
    };
    cx.observed.suite = Some(suite.id);
    cx.observed.group = Some(group);

    // Emit the server flight: SH, Certificate, SKE, [CertificateRequest],
    // ServerHelloDone. Per RFC 5246 §7.3, CertificateRequest comes
    // AFTER ServerKeyExchange and BEFORE ServerHelloDone.
    let server_hello = config.server_hello(&hello, &wants, alpn.as_deref());
    send(cx.records, &mut transcript, &server_hello);
    cx.records.check_write_error()?;
    cx.observed.alpn = alpn;
    // Only the queued ServerHello can acknowledge the client's offer.
    if limit.is_some() {
        cx.records.peer_record_size_limit = limit;
        cx.records.inbound_record_size_limit = common.record_size_limit;
    }
    let chain = config.identity.chain();
    let certificate = CertificateList::encode(chain, CertificateFormat::Tls12, |_| Vec::new());
    send(cx.records, &mut transcript, &certificate);
    if let Some(ocsp) = &common.stapled_ocsp_response
        && wants.ocsp
    {
        let status = crate::tls::codec::handshake12::encode_certificate_status(ocsp);
        send(cx.records, &mut transcript, &status);
    }
    let (own, exchange) = config.key_exchange(&hello, group, scheme, &mut cx.side.rng)?;
    send(cx.records, &mut transcript, &exchange);
    let demand = Demand::of(common);
    if matches!(demand, Demand::Certificate(_)) {
        let request = config.certificate_request();
        send(cx.records, &mut transcript, &request);
    }
    send(cx.records, &mut transcript, &ServerHelloDone.encode());
    cx.records.check_write_error()?;

    let exchanging = Box::new(Exchanging12 {
        hello,
        transcript,
        own,
    });
    // mTLS: the client's first message after our SHDone is Certificate.
    Ok(Progress::Continue(match demand {
        Demand::Certificate(requested) => ServerState12::ClientCertificate(exchanging, requested),
        Demand::Nobody(client) => {
            ServerState12::ClientKeyExchange(exchanging, ClientAnswer::Nothing(client))
        }
    }))
}

impl ServerConfig12 {
    fn server_hello(&self, hello: &Hello12, wants: &Wanted12, alpn: Option<&[u8]>) -> Vec<u8> {
        let mut extensions: Vec<(ExtensionType, Vec<u8>)> = Vec::new();
        if wants.renegotiation {
            extensions.push(ext::renegotiation_info_empty());
        }
        if let Some(p) = alpn {
            extensions.push(ext::alpn_protocols(&[p]));
        }
        // RFC 7627 §5.1: echo `extended_master_secret` when negotiated.
        if hello.extended {
            extensions.push(ext::extended_master_secret_empty());
        }
        if wants.formats {
            extensions.push(ext::ec_point_formats());
        }
        if let (Some(limit), true) = (self.common.record_size_limit, wants.limit) {
            extensions.push(ext::record_size_limit(
                limit.announced(ProtocolVersion::TLSv1_2),
            ));
        }
        if wants.ocsp {
            extensions.push(ext::status_request_sh_ack());
        }

        // The client's `session_id` is never echoed: there is no session behind
        // it, so an echo would promise a resumption we cannot honour.
        ServerHello {
            random: hello.server_random,
            session_id: Vec::new(),
            cipher_suite: hello.suite.suite,
            extensions,
        }
        .encode()
    }

    /// Our ephemeral key, and the `ServerKeyExchange` that has its share, signed under
    /// `scheme`.
    fn key_exchange(
        &self,
        hello: &Hello12,
        group: NamedGroup,
        scheme: SignatureScheme,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(EcdheKey, Vec<u8>), Error> {
        let curve =
            Curve::of(group).ok_or(Error::Internal(crate::tls::InternalFault::UnsupportedGroup))?;
        let own = EcdheKey::generate(curve, rng)?;
        let point = crate::tls::crypto::kex::outgoing(own.share());
        let to_sign = signed_message(&hello.client_random, &hello.server_random, group, &point);
        let version = ProtocolVersion::TLSv1_2;
        let signature = self
            .identity
            .key
            .sign(version, scheme, &to_sign, Some(rng))?;
        let exchange = ServerKeyExchange {
            group,
            point,
            scheme,
            signature,
        }
        .encode();
        Ok((own, exchange))
    }

    /// RFC 5246 §7.4.4: a `CertificateRequest` listing the cert types
    /// and signatures the policy permits, and an empty CA
    /// list (we accept any chain that validates against the configured `roots`).
    ///
    /// The version has one list for the client's own signature and for those on its
    /// certificates. This is the one for its own, which its `CertificateVerify`
    /// is held to: listing what the policy permits on certificates alone, as
    /// RSA PKCS#1 with SHA-512 by default, would invite a signature that is
    /// then refused. The chain is judged by the policy, whatever is listed.
    fn certificate_request(&self) -> Vec<u8> {
        CertificateRequest12 {
            cert_types: self.request.certificate_types(),
            sig_schemes: self.request.schemes.clone(),
            cas: Vec::new(),
        }
        .encode()
    }
}

fn on_client_key_exchange<R: RngCore + CryptoRng>(
    cx: &mut Cx<'_, Server12<R>>,
    exchanging: Exchanging12,
    client: ClientAnswer,
    message: Received<'_>,
) -> Step<Server12<R>> {
    message.require(hs_type::CLIENT_KEY_EXCHANGE, Due::ClientKeyExchange)?;
    let cke = ClientKeyExchange::decode(message.body())?;

    // Complete ECDHE and derive the premaster. Our key is of no use after that.
    let premaster = exchanging
        .own
        .agree(&cke.point, Message::ClientKeyExchange)?;
    let Exchanging12 {
        hello,
        mut transcript,
        own,
    } = exchanging;
    drop(own);

    transcript.update(message.raw());
    let key_log = cx.side.config.common.key_log.as_ref();
    let (keys, pair) = Keys12::derive(hello, premaster, &transcript, key_log);
    let keyed = Box::new(Keyed12 {
        keys,
        transcript,
        write: pair.server,
    });

    // mTLS: if the client presented a non-empty Certificate, the next
    // message is CertificateVerify (RFC 5246 §7.4.8). Otherwise it is
    // their CCS + Finished.
    Ok(Progress::Continue(match client {
        ClientAnswer::Shown(client) => ServerState12::CertificateVerify(keyed, pair.client, client),
        ClientAnswer::Nothing(client) => {
            cx.records.expect_change(pair.client)?;
            ServerState12::Finished(keyed, client)
        }
    }))
}

/// RFC 8446 §4.1.3 marks a TLS 1.3 server negotiating TLS 1.2.
fn apply_downgrade_sentinel(sr: &mut [u8; 32]) {
    sr[24..].copy_from_slice(&crate::tls::codec::DOWNGRADE_SENTINEL_TLS12);
}

#[cfg(test)]
mod tests;
