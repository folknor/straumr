//! The TLS 1.2 client handshake (RFC 5246) - ECDHE-AEAD.
//!
//! [`ClientConnection12`] drives a full two-round-trip TLS 1.2 client handshake using
//! the AEAD-ECDHE suites only:
//!
//! * `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` / `AES_256_GCM_SHA384` /
//!   `CHACHA20_POLY1305_SHA256`
//! * `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` / `AES_256_GCM_SHA384` /
//!   `CHACHA20_POLY1305_SHA256`
//!
//! It is another [`Side`] than the TLS 1.3 client ([`super::client`]), for
//! the wire formats, key schedule (PRF vs HKDF), and record-protection
//! semantics differ. TLS 1.2 carries the content type in the record header.
//! Only AES-GCM carries an explicit eight-byte nonce.
//!
//! Supports mTLS via [`crate::tls::ClientConfigBuilder::identity`] (sharing the same
//! [`crate::tls::opts::EngineIdentity`] type as the TLS 1.3 client). Every
//! handshake is a full one. The client offers no session and asks for no
//! ticket, so a server that sends one all the same breaks the protocol (RFC
//! 5077 §3.3: it has to be announced in the ServerHello, which RFC 5246
//! §7.4.1.4 allows only in answer to a client that asked).

use super::completion::{Established, PeerFinished};
use super::engine::{Branch, Input};
use super::engine::{Cx, Engine, Progress, Received, RecordLayer, Side, Step, send};
use super::hello::{Advertisement, Mode, Proposal};
use super::keys12::{Hello12, Keys12};
use super::peer::{ServerCertificates, VerifiedServer};
use super::record12::Records12;
use crate::tls::InternalFault;
use crate::tls::Offer;
use crate::tls::ProtocolVersion;
use crate::tls::Role;
use crate::tls::codec::extension as ext;
use crate::tls::codec::handshake12::{CertificateRequest12, ClientKeyExchange, ServerHelloDone};
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, ClientRandom, ExtensionType,
    ServerHello, SignatureScheme,
};
use crate::tls::config::AlpnName;
use crate::tls::crypto::Transcript;
#[cfg(test)]
use crate::tls::crypto::default_suites;
use crate::tls::crypto::kex::ecdhe::EcdheKey;
#[cfg(test)]
use crate::tls::crypto::lookup_tls12;
use crate::tls::crypto::sign::PreparedSigner;
use crate::tls::groups::Group12;
use crate::tls::limits::RecordLimits;
use crate::tls::opts::{ClientCommon, EngineIdentity};
use crate::tls::{
    Error, HandshakeField as Field, HandshakeMessage as Message, ProtocolFault as Fault,
    ReferenceName,
};
#[cfg(test)]
use crate::tls::{RootCertStore, Versions};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::rng::CryptoRng;

/// Configuration for a TLS 1.2 client connection.
///
/// Parallels [`super::client::ClientConfig`], including mTLS
/// ([`crate::tls::opts::EngineIdentity`], shared with the TLS 1.3 path).
#[derive(Clone)]
pub(crate) struct ClientConfig12 {
    pub(crate) common: Arc<ClientCommon>,
    /// The plan used to prepare a TLS 1.2-only hello.
    pub(crate) plan: Arc<Offer>,
    /// Test-only: the `signature_algorithms` the ClientHello carries in
    /// place of what the policy permits, to model a peer whose
    /// 1.2 offer differs from ours (Mbed TLS lists no RSA-PSS scheme).
    #[cfg(test)]
    pub(crate) test_signature_algorithms: Option<Vec<SignatureScheme>>,
}

impl ClientConfig12 {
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
        let plan = Offer::of_defaults(&common, Versions::Tls12);
        Self::new(Arc::new(common), Arc::new(plan))
    }
    pub(crate) fn new(common: Arc<ClientCommon>, plan: Arc<Offer>) -> Self {
        ClientConfig12 {
            common,
            plan,
            #[cfg(test)]
            test_signature_algorithms: None,
        }
    }

    /// The `signature_algorithms` a 1.2 ClientHello built from this config
    /// carries.
    fn tls12_signature_schemes(&self) -> Vec<SignatureScheme> {
        #[cfg(test)]
        if let Some(list) = &self.test_signature_algorithms {
            return list.clone();
        }
        self.plan.signature_schemes.clone()
    }
}

/// A TLS 1.2 client connection.
pub(crate) type ClientConnection12 = Engine<Client12>;

/// What a TLS 1.2 client keeps.
pub(crate) struct Client12 {
    pub(super) common: Arc<ClientCommon>,
    pub(super) server_name: Option<ReferenceName>,
}

/// The client handshake progress, by what is due.
pub(crate) enum ClientState12 {
    ServerHello(Box<Offered12>),
    /// The flag says whether the server echoed `status_request`.
    Certificate(Box<Running12>, Staple),
    /// RFC 6066 §8: after `Certificate`, a server that echoed
    /// `status_request` in SH may send a `CertificateStatus` (type 22).
    CertificateStatus(Box<Running12>, Box<ServerCertificates>),
    ServerKeyExchange(Box<Running12>, Box<ServerCertificates>),
    /// The server has passed the configured checks and proved possession
    /// of the leaf key by signing the exchange. A CertificateRequest may
    /// still arrive before.
    ServerHelloDone(Box<Exchanged12>, CertificateAnswer12),
    /// We've sent our ClientKeyExchange / ChangeCipherSpec / Finished, and
    /// expect the server's ChangeCipherSpec, then its encrypted Finished.
    Finished(Box<Flown12>),
}

/// Our hello is out.
pub(crate) struct Offered12 {
    first: super::opening::Flight<Ephemerals>,
    reply: super::opening::First<ServerHello>,
}

/// Both hellos are known.
pub(crate) struct Running12 {
    hello: Hello12,
    offer: Advertisement,
    transcript: Transcript,
    ephemerals: Ephemerals,
    prepared_signer: Option<PreparedSigner>,
}

/// The server has proved who it is, and sent its half of the key exchange.
pub(crate) struct Exchanged12 {
    group: Group12,
    hello: Hello12,
    transcript: Transcript,
    server: VerifiedServer,
    /// Of the group that the server chose. The others are gone.
    own: EcdheKey,
    point: Vec<u8>,
    prepared_signer: Option<PreparedSigner>,
}

/// Our flight is out.
pub(crate) struct Flown12 {
    group: Group12,
    keys: Box<Keys12>,
    transcript: Transcript,
    server: VerifiedServer,
}

/// What the server's `CertificateRequest` has us do.
pub(crate) enum CertificateAnswer12 {
    /// There was none, so there is no `Certificate` of ours either.
    NotAsked,
    /// Our identity is not "suitable" for the request, or there is none. RFC 5246 §7.4.6 has
    /// us send an empty `Certificate`, and the server decides whether that is fatal.
    Without,
    /// Our `CertificateVerify` is under this.
    Under(SignatureScheme),
}

/// An ephemeral key for every group we can be asked for, since a client learns the group
/// only when it needs the key.
pub(super) struct Ephemerals(Vec<(Group12, EcdheKey)>);

pub(crate) enum Staple {
    Absent,
    Promised,
}
impl Ephemerals {
    /// Groups that TLS 1.2 does not have get none.
    pub(super) fn try_generate<R: CryptoRng>(
        rng: &mut R,
        groups: &[crate::tls::NamedGroup],
    ) -> Result<Self, Error> {
        let curves = groups.iter().filter_map(|g| g.tls12());
        curves
            .map(|group| Ok((group, EcdheKey::generate(group.curve(), rng)?)))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// The one for `group`.
    fn choose(self, group: Group12) -> Result<EcdheKey, Error> {
        let key = self.0.into_iter().find(|(g, _)| *g == group);
        let (_, key) = key.ok_or(InternalFault::MissingEphemeral)?;
        Ok(key)
    }
}

#[cfg(test)]
use crate::tls::codec::{CipherSuite, GroupCode};

impl ClientConnection12 {
    #[cfg(test)]
    pub(crate) fn new_with_offer<R: CryptoRng>(
        mut config: ClientConfig12,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[GroupCode],
    ) -> Self {
        let plan = Arc::make_mut(&mut config.plan);
        plan.cipher_suites = suites
            .iter()
            .filter_map(|s| crate::tls::SupportedCipherSuite::from_codepoint(s.codepoint()))
            .collect();
        plan.groups = super::fixture_groups(groups);
        Self::new(config, server_name, rng).expect("ClientHello encodes")
    }

    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// The configuration plan supplies the suites and groups. Entropy
    /// for the client random and ephemeral keys comes from `rng`.
    #[cfg(test)]
    pub fn new<R: CryptoRng>(
        config: ClientConfig12,
        server_name: Option<ReferenceName>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let (side, first, hello) = Self::prepare(config, server_name, rng)?;
        let mut io = super::records::RecordBuffers::default();
        io.output
            .plain(crate::tls::ContentType::Handshake, &hello)?;
        Ok(
            Self::opened(side, first, super::opening::First::Fixture, io)
                .before_hello(Role::Client, crate::tls::Versions::Tls12),
        )
    }

    pub(super) fn prepare<R: CryptoRng>(
        config: ClientConfig12,
        server_name: Option<ReferenceName>,
        rng: &mut R,
    ) -> Result<(Client12, super::opening::Flight<Ephemerals>, Vec<u8>), Error> {
        let ephemerals = Ephemerals::try_generate(rng, &config.plan.groups)?;
        let mut random = ClientRandom([0; 32]);
        rng.try_fill_bytes(&mut random.0).map_err(Error::Entropy)?;
        let (hello, offer) = Proposal {
            suites: config
                .plan
                .cipher_suites
                .iter()
                .copied()
                .filter(|s| s.version() == ProtocolVersion::TLSv1_2)
                .collect(),
            #[cfg(test)]
            wire_suites: None,
            groups: config.plan.groups.clone(),
            schemes: config.tls12_signature_schemes(),
            advice: &config.plan.advice,
            common: &config.common,
            name: server_name.as_ref(),
            mode: Mode::Pinned12,
        }
        .encode(random)?;
        let prepared_signer = PreparedSigner::reserve(config.common.identity.as_ref(), rng)?;
        let side = Client12 {
            common: config.common,
            server_name,
        };
        let mut transcript = Transcript::new();
        transcript.update(&hello);
        Ok((
            side,
            super::opening::Flight {
                prepared_signer,
                offer,
                transcript,
                keys: ephemerals,
            },
            hello,
        ))
    }

    pub(super) fn opened(
        side: Client12,
        first: super::opening::Flight<Ephemerals>,
        reply: super::opening::First<ServerHello>,
        io: super::records::RecordBuffers,
    ) -> Self {
        Engine::at(
            side,
            Records12::new(Role::Client, io),
            ClientState12::ServerHello(Box::new(Offered12 { first, reply })),
        )
    }
}

impl Side for Client12 {
    type Records = Records12;
    type State = ClientState12;
    #[cfg(feature = "ureq")]
    const ROLE: Role = Role::Client;

    fn input<'a>(&self, state: &'a ClientState12) -> Input<'a> {
        use ClientState12::*;
        match state {
            ServerHello(..) => Input::Message(crate::tls::Due::ServerHello),
            Certificate(..) => Input::Certificate(self.common.certificate_message),
            CertificateStatus(..) => Input::Message(crate::tls::Due::StatusOrKeyExchange),
            ServerKeyExchange(..) => Input::Message(crate::tls::Due::ServerKeyExchange),
            ServerHelloDone(_, CertificateAnswer12::NotAsked) => {
                Input::Message(crate::tls::Due::HelloDoneOrRequest)
            }
            ServerHelloDone(..) => Input::Message(crate::tls::Due::ServerHelloDone),
            Finished(..) => Input::Message(crate::tls::Due::Finished),
        }
    }
    fn skip(message: Received<'_>) -> Result<bool, Error> {
        super::record12::hello_request(message)
    }
    fn on_message(
        cx: &mut Cx<'_, Self>,
        state: ClientState12,
        message: Received<'_>,
        branch: Branch,
    ) -> Step<Self> {
        match state {
            ClientState12::ServerHello(offered) => on_server_hello(cx, *offered, message),
            ClientState12::Certificate(mut running, status) => {
                // Kept unjudged. The chain, the staple that may follow and the
                // caller's verifier are judged together at `ServerKeyExchange`, whose
                // signature is the first use of the leaf key.
                let certificates = Box::new(ServerCertificates::tls12(message.body())?);
                running.transcript.update(message.raw());
                Ok(Progress::Continue(if matches!(status, Staple::Promised) {
                    ClientState12::CertificateStatus(running, certificates)
                } else {
                    ClientState12::ServerKeyExchange(running, certificates)
                }))
            }
            ClientState12::CertificateStatus(mut running, certificates) => match branch {
                Branch::Optional => {
                    let whole = Message::CertificateStatus.field(Field::Body);
                    let response = ext::parse_certificate_status(message.body(), whole)?;
                    let certificates = Box::new(certificates.with_leaf_status(response));
                    running.transcript.update(message.raw());
                    let next = ClientState12::ServerKeyExchange(running, certificates);
                    Ok(Progress::Continue(next))
                }
                // RFC 6066 §8: a server "MAY also choose not to send a
                // CertificateStatus message, even if [it] has sent a
                // status_request extension in the server hello message".
                Branch::Required => on_server_key_exchange(cx, *running, *certificates, message),
            },
            ClientState12::ServerKeyExchange(running, certificates) => {
                on_server_key_exchange(cx, *running, *certificates, message)
            }
            ClientState12::ServerHelloDone(exchanged, answer) => {
                on_server_hello_done(cx, exchanged, &answer, message, branch)
            }
            ClientState12::Finished(flown) => {
                let Flown12 {
                    group,
                    keys,
                    mut transcript,
                    server,
                } = *flown;
                let server =
                    PeerFinished::tls12(server, &keys, cx.records, &mut transcript, message)?;
                Established::client12(group, cx.records, keys, server).map(Progress::Complete)
            }
        }
    }
}

fn on_server_hello(
    cx: &mut Cx<'_, Client12>,
    offered: Offered12,
    message: Received<'_>,
) -> Step<Client12> {
    const THIS: Message = Message::ServerHello;
    let super::opening::Flight {
        offer,
        transcript,
        keys: ephemerals,
        prepared_signer,
    } = offered.first;
    let common = &cx.side.common;
    let sh = offered.reply.get(message, |body| {
        let hello = ServerHello::decode(body)?;
        super::client::server_version(&hello, crate::tls::Versions::Tls12, false)?;
        Ok(hello)
    })?;

    // RFC 5246 §7.4.1.4. No body can be interpreted until the response
    // has been checked against this ClientHello, including on a mixed offer.
    use ext::Response12;
    let mut renegotiation = None;
    let mut protocol = None;
    let mut record_limit = None;
    let mut status = None;
    let mut extended = None;
    for (ty, data) in &sh.extensions {
        match Response12::read(*ty, data, offer.extensions())? {
            // Some servers echo their groups. Only our original offer
            // constrains ServerKeyExchange.
            Response12::Groups => {
                ext::parse_supported_groups(data, THIS)?;
            }
            Response12::Formats => ext::check_ec_point_formats(data, THIS)?,
            Response12::ServerName => ext::check_empty(data, THIS, *ty)?,
            Response12::Status => status = Some(data.as_slice()),
            Response12::Alpn => protocol = Some(data.as_slice()),
            Response12::RecordLimit => record_limit = Some(data.as_slice()),
            Response12::ExtendedMasterSecret => extended = Some(data.as_slice()),
            Response12::Renegotiation => renegotiation = Some(data.as_slice()),
        }
    }

    // Selected suite must be one we offered AND one we recognise. (The
    // SCSV pseudo-suite 0x5600 is never among those, so a server
    // echoing it as the selected suite gets rejected here.)
    let suite = sh
        .selected(&offer.suites)
        .and_then(crate::tls::crypto::SuiteParams::tls12)
        .ok_or(Fault::UnofferedSuite12)?;
    // RFC 5746 §3.4: if the client included `renegotiation_info` (which
    // we always do), the server MUST echo it with an empty body in SH.
    let reneg = renegotiation.ok_or(Fault::NoSecureRenegotiation)?;
    ext::check_renegotiation_info(reneg, THIS)?;

    let alpn = protocol
        .map(|body| super::common::check_alpn(body, &offer.alpn, THIS))
        .transpose()?;
    if alpn
        .as_deref()
        .is_some_and(|name| AlpnName::requires_http2_baseline(name, ProtocolVersion::TLSv1_2))
    {
        // Configuration checked this before sending. A discrepancy in our
        // actual offer is a local error, even if the peer chose h2.
        AlpnName::check_http2_baseline(offer.groups.iter().copied(), offer.suites.iter().copied())
            .map_err(|_| InternalFault::HandshakeState)?;
    }
    // Optional record_size_limit echo (RFC 8449): the server's value
    // bounds what we send; the value we offered now binds what the server
    // sends under the keys this handshake establishes. An echo we never
    // solicited is an unsupported extension (RFC 5246 §7.4.1.4).
    let limits = if let Some(rsl) = record_limit {
        let limit = ext::parse_record_size_limit(rsl, THIS)?;
        let Some(ours) = offer.limit else {
            return Err(InternalFault::HandshakeState.into());
        };
        Some(RecordLimits {
            send: Some(limit),
            receive: Some(ours),
        })
    } else {
        None
    };
    // RFC 6066 §8: only a server that echoes an empty `status_request`
    // here may send a `CertificateStatus` right after `Certificate`.

    if let Some(body) = status {
        ext::check_empty(body, THIS, ExtensionType::STATUS_REQUEST)?;
    }
    // Both ClientHello builders offer EMS. Validate the empty echo (RFC 7627 §5.1).

    match extended {
        Some(body) => ext::check_empty(body, THIS, ExtensionType::EXTENDED_MASTER_SECRET)?,
        // RFC 7627 §5.3: when the server doesn't echo our offer,
        // the connection MUST abort if EMS is required (the
        // default). Without EMS the master secret is not bound to
        // the handshake transcript, opening the triple-handshake
        // family of cross-protocol attacks.
        None if common.require_extended_master_secret => {
            return Err(Error::ExtendedMasterSecretRequired);
        }
        None => {}
    }

    // Pin the negotiated hash on the transcript now that we know it.
    let mut transcript = transcript.with_alg(suite.hash);
    transcript.update(message.raw());

    if let Some(limits) = limits {
        cx.records.install_limits(limits);
    }
    cx.observed.alpn = alpn;
    cx.observed.suite = Some(suite.id);
    let running = Running12 {
        hello: Hello12 {
            suite,
            client_random: offer.random(),
            server_random: sh.random,
            extended: extended.is_some(),
        },
        offer,
        transcript,
        ephemerals,
        prepared_signer,
    };
    let next = ClientState12::Certificate(
        Box::new(running),
        if status.is_some() {
            Staple::Promised
        } else {
            Staple::Absent
        },
    );
    Ok(Progress::Continue(next))
}

/// Judges the server and verifies the signature that proves it holds the
/// leaf key. Nothing past this message is reached without both.
fn on_server_key_exchange(
    cx: &mut Cx<'_, Client12>,
    running: Running12,
    certificates: ServerCertificates,
    message: Received<'_>,
) -> Step<Client12> {
    let Running12 {
        hello,
        offer,
        mut transcript,
        ephemerals,
        prepared_signer,
    } = running;
    let (server, exchange) = certificates.prove12(
        &cx.side.common,
        cx.side.server_name.as_ref(),
        (&offer.groups, &offer.schemes),
        &hello,
        &mut transcript,
        message,
    )?;
    cx.observed.peer_signature_scheme = Some(server.scheme());
    cx.observed.group = Some(exchange.group.name());
    let exchanged = Exchanged12 {
        group: exchange.group,
        hello,
        transcript,
        server,
        own: ephemerals.choose(exchange.group)?,
        point: exchange.point,
        prepared_signer,
    };
    let next = ClientState12::ServerHelloDone(Box::new(exchanged), CertificateAnswer12::NotAsked);
    Ok(Progress::Continue(next))
}

fn on_server_hello_done(
    cx: &mut Cx<'_, Client12>,
    mut exchanged: Box<Exchanged12>,
    answer: &CertificateAnswer12,
    message: Received<'_>,
    branch: Branch,
) -> Step<Client12> {
    // mTLS: a `CertificateRequest` (RFC 5246 §7.4.4) MAY appear between
    // ServerKeyExchange and ServerHelloDone.
    if matches!(branch, Branch::Optional) {
        let request = CertificateRequest12::decode(message.body())?;
        let answer = answer_to(cx.side.common.identity.as_ref(), &request)?;
        exchanged.transcript.update(message.raw());
        let next = ClientState12::ServerHelloDone(exchanged, answer);
        return Ok(Progress::Continue(next));
    }
    let _ = ServerHelloDone::decode(message.body())?;
    exchanged.transcript.update(message.raw());

    // Complete ECDHE and compute the premaster.
    let premaster = exchanged
        .own
        .premaster(&exchanged.point, Message::ServerKeyExchange)?;
    let point = crate::tls::crypto::kex::outgoing(exchanged.own.share());
    let Exchanged12 {
        group,
        hello,
        mut transcript,
        server,
        own,
        point: _,
        prepared_signer,
    } = *exchanged;
    drop(own);

    // If the server asked for a client cert, our Certificate comes
    // FIRST (RFC 5246 §7.3) - feed it into the transcript before the CKE
    // so the EMS session_hash includes it. Neither message is sent before
    // there is a signature, or a client that cannot sign would show its
    // certificate, in the clear, ahead of the alert.
    let encode = |chain: Option<&crate::tls::CertChain>| {
        CertificateList::encode(chain, CertificateFormat::Tls12(Role::Client), |_| {
            Vec::new()
        })
    };
    let (certificate, signing) = match answer {
        CertificateAnswer12::NotAsked => (None, None),
        CertificateAnswer12::Without => (Some(encode(None)), None),
        CertificateAnswer12::Under(scheme) => {
            let signer = prepared_signer.ok_or(InternalFault::MissingSigner)?;
            let certificate = encode(Some(signer.identity.chain()));
            (Some(certificate), Some((*scheme, signer)))
        }
    };
    if let Some(certificate) = &certificate {
        transcript.update(certificate);
    }
    let cke = ClientKeyExchange { point }.encode();
    transcript.update(&cke);
    let key_log = cx.side.common.key_log.as_ref();
    let (keys, pair) = Keys12::derive(hello, premaster, &transcript, key_log);

    // CertificateVerify (RFC 5246 §7.4.8) is signed over the raw concatenated handshake
    // messages from CH up to and including ClientKeyExchange - the signer hashes
    // them internally per its scheme.
    let verify = if let Some((scheme, signer)) = signing {
        let signature = signer
            .sign(
                ProtocolVersion::TLSv1_2,
                scheme,
                transcript.buffered_bytes(),
            )?
            .ok_or(InternalFault::ExternalSigner12)?;
        let verify = CertificateVerify {
            scheme,
            signature: &signature,
        }
        .encode();
        transcript.update(&verify);
        Some(verify)
    } else {
        None
    };
    for message in certificate.iter().chain([&cke]).chain(&verify) {
        cx.records.emit_handshake(message)?;
    }

    // ChangeCipherSpec is outside the transcript. Everything after it is protected, starting
    // with our Finished, and the server's comes under the other key.
    cx.records.change_write_key(pair.client)?;
    cx.records.expect_change(pair.server)?;
    let finished = keys.finished(Role::Client, &transcript);
    send(cx.records, &mut transcript, &finished)?;
    let flown = Flown12 {
        group,
        keys,
        transcript,
        server,
    };
    Ok(Progress::Continue(ClientState12::Finished(Box::new(flown))))
}

/// The scheme our identity signs the `CertificateVerify` under, if
/// the server's `CertificateRequest` admits it (RFC 5246 §7.4.4 and
/// §7.4.8: the scheme "MUST be one of those present in the
/// supported_signature_algorithms field", and the key must be of a
/// listed `certificate_types` entry - `rsa_sign` (1) for RSA,
/// `ecdsa_sign` (64) for ECDSA).
///
/// Configuration validation excludes keys requiring external signing.
fn answer_to(
    identity: Option<&Arc<EngineIdentity>>,
    request: &CertificateRequest12,
) -> Result<CertificateAnswer12, Error> {
    let Some(own) = identity else {
        return Ok(CertificateAnswer12::Without);
    };
    let cert_type = own
        .signing
        .tls12
        .as_ref()
        .ok_or(Error::UnsupportedKeyType)?
        .source;
    // RFC 5246 §7.4.4: the list is for our certificates as well. To send others
    // would reveal in the clear who we are, and can end a handshake that goes on
    // without a certificate. A server that accepts more than it lists loses by
    // this, but nothing tells it from the other kind. A self-signed certificate
    // is of use only to a server that knows it already. The signature on it
    // vouches for nothing there, so that one is not held to the list.
    if !request.cert_types.contains(&cert_type) || !own.chain_is_listed(&request.sig_schemes) {
        return Ok(CertificateAnswer12::Without);
    }
    let scheme = own.negotiate(ProtocolVersion::TLSv1_2, &request.sig_schemes);
    Ok(scheme.map_or(CertificateAnswer12::Without, |scheme| {
        CertificateAnswer12::Under(scheme)
    }))
}

#[cfg(test)]
mod tests;
