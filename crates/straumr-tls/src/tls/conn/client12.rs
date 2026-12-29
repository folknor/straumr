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
use super::engine::{Cx, Engine, Progress, Received, RecordLayer, Side, Step, send};
use super::keys12::{Hello12, Keys12};
use super::peer::{ServerCertificates, VerifiedServer};
use super::record12::Records12;
use crate::tls::codec::extension as ext;
use crate::tls::codec::handshake12::{CertificateRequest12, ClientKeyExchange, ServerHelloDone};
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, CipherSuite, ClientHello, ExtensionType,
    NamedGroup, Random, ServerHello, SignatureScheme, hs_type,
};
use crate::tls::crypto::Sender;
#[cfg(test)]
use crate::tls::crypto::default_suites;
use crate::tls::crypto::kex::ecdhe::{Curve, EcdheKey};
use crate::tls::crypto::sign::PreparedSigner;
use crate::tls::crypto::{Transcript, lookup_tls12};
use crate::tls::opts::{ClientCommon, EngineIdentity};
use crate::tls::plan::ClientPlan;
use crate::tls::{
    CertificateMessageLimit, Due, Error, ExtensionRule, HandshakeField as Field,
    HandshakeMessage as Message, ProtocolFault as Fault, ProtocolVersion, ReferenceName,
    SigningKey, SupportedCipherSuite, VersionFault,
};
#[cfg(test)]
use crate::tls::{RootCertStore, Versions};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::rng::{CryptoRng, RngCore};

/// Configuration for a TLS 1.2 client connection.
///
/// Parallels [`super::client::ClientConfig`], including mTLS
/// ([`crate::tls::opts::EngineIdentity`], shared with the TLS 1.3 path).
#[derive(Clone)]
pub(crate) struct ClientConfig12 {
    pub(crate) common: Arc<ClientCommon>,
    /// What a hello of its own says. A client that adopts one for both versions
    /// reads that instead.
    pub(crate) plan: Arc<ClientPlan>,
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
        let plan = ClientPlan::of_defaults(&common, Versions::Tls12);
        Self::new(Arc::new(common), Arc::new(plan))
    }
    pub(crate) fn new(common: Arc<ClientCommon>, plan: Arc<ClientPlan>) -> Self {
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
        self.plan.schemes.clone()
    }
}

/// A TLS 1.2 client connection.
pub(crate) type ClientConnection12 = Engine<Client12>;

/// What a TLS 1.2 client keeps.
pub(crate) struct Client12 {
    pub(super) config: ClientConfig12,
    pub(super) server_name: Option<ReferenceName>,
}

/// The client handshake progress, by what is due.
pub(crate) enum ClientState12 {
    ServerHello(Box<Offered12>),
    /// The flag says whether the server echoed `status_request`.
    Certificate(Box<Running12>, bool),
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

/// What our hello offered, however it was sent.
struct Offer12 {
    /// In preference order.
    suites: Vec<SupportedCipherSuite>,
    groups: Vec<NamedGroup>,
    /// The `signature_algorithms`, which can be those of TLS 1.3 too.
    schemes: Vec<SignatureScheme>,
    /// Whether it asked for an OCSP response.
    ocsp: bool,
}

/// Our hello is out.
pub(crate) struct Offered12 {
    offer: Offer12,
    random: Random,
    transcript: Transcript<()>,
    ephemerals: Ephemerals,
    prepared_signer: Option<PreparedSigner>,
}

/// Both hellos are known.
pub(crate) struct Running12 {
    hello: Hello12,
    offer: Offer12,
    transcript: Transcript,
    ephemerals: Ephemerals,
    prepared_signer: Option<PreparedSigner>,
}

/// The server has proved who it is, and sent its half of the key exchange.
pub(crate) struct Exchanged12 {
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
struct Ephemerals(Vec<(NamedGroup, EcdheKey)>);

impl Ephemerals {
    /// Groups that TLS 1.2 does not have get none.
    fn try_generate<R: RngCore + straumr_crypto::rng::CryptoRng>(
        rng: &mut R,
        groups: &[NamedGroup],
    ) -> Result<Self, Error> {
        let curves = groups.iter().filter_map(|&g| Some((g, Curve::of(g)?)));
        curves
            .map(|(group, curve)| Ok((group, EcdheKey::generate(curve, rng)?)))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// The one for `group`.
    fn choose(self, group: NamedGroup) -> Result<EcdheKey, Error> {
        let key = self.0.into_iter().find(|(g, _)| *g == group);
        let (_, key) = key.ok_or(Error::InappropriateState)?;
        Ok(key)
    }
}

// Both a fresh offer and a handoff keep the recognized suites in wire
// order. Membership then supplies the parameters for the chosen suite.
fn suites_for_tls12(
    suites: impl IntoIterator<Item = CipherSuite>,
) -> Vec<crate::tls::SupportedCipherSuite> {
    suites
        .into_iter()
        .filter_map(lookup_tls12)
        .map(|suite| suite.id)
        .collect()
}

impl ClientConnection12 {
    /// Starts a client handshake to `server_name`, emitting the `ClientHello`.
    /// The configuration plan supplies the suites and groups. Entropy
    /// for the client random and ephemeral keys comes from `rng`.
    pub fn new<R: RngCore + CryptoRng>(
        config: ClientConfig12,
        server_name: Option<ReferenceName>,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let suites = config.plan.wire_suites();
        let groups = crate::tls::groups::wire(&config.plan.groups);
        Self::try_new_with_offer(config, server_name, rng, &suites, &groups)
    }

    /// Test shorthand for [`Self::try_new_with_offer`] that panics on error.
    #[cfg(test)]
    pub(crate) fn new_with_offer<R: RngCore + CryptoRng>(
        config: ClientConfig12,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Self {
        Self::try_new_with_offer(config, server_name, rng, suites, groups)
            .expect("ClientHello encodes")
    }

    /// Like [`new`](Self::new) but with an explicit cipher-suite and
    /// key-exchange-group offer. The given suites are filtered to those we
    /// recognise; unknown codepoints are silently dropped. Fails with
    /// `Error::Internal` when the ClientHello cannot be encoded.
    pub(crate) fn try_new_with_offer<R: RngCore + CryptoRng>(
        config: ClientConfig12,
        server_name: Option<ReferenceName>,
        rng: &mut R,
        suites: &[CipherSuite],
        groups: &[NamedGroup],
    ) -> Result<Self, Error> {
        let ephemerals = Ephemerals::try_generate(rng, groups)?;
        let mut random: Random = [0u8; 32];
        rng.try_fill_bytes(&mut random).map_err(Error::Entropy)?;
        let offer = Offer12 {
            suites: suites_for_tls12(suites.iter().copied()),
            groups: groups.to_vec(),
            schemes: config.tls12_signature_schemes(),
            ocsp: config.common.requests_ocsp(),
        };
        let prepared_signer = PreparedSigner::reserve(config.common.identity.as_ref(), rng)?;
        let side = Client12 {
            config,
            server_name,
        };
        let hello = side.hello(random, &offer)?;
        let mut transcript = Transcript::new();
        transcript.update(&hello);
        let mut records = Records12::of_client();
        records.emit_handshake(&hello)?;
        let offered = Offered12 {
            offer,
            random,
            transcript,
            ephemerals,
            prepared_signer,
        };
        let state = ClientState12::ServerHello(Box::new(offered));
        Ok(Engine::at(side, records, state))
    }

    /// Resume at ServerHello with the hybrid offer and its exact transcript.
    /// TLS 1.2 sends its ECDHE key only in ClientKeyExchange, so generate
    /// fresh keys for the advertised curves this engine can complete.
    pub(crate) fn adopt_sent_client_hello<R: RngCore + CryptoRng>(
        config: ClientConfig12,
        server_name: Option<ReferenceName>,
        hello: super::SentHello,
        rng: &mut R,
    ) -> Result<Self, Error> {
        let super::SentHello {
            transcript,
            random,
            suites,
            mut groups,
            schemes,
            extensions,
            prepared_signer,
        } = hello;
        if !extensions.contains(&ExtensionType::EXTENDED_MASTER_SECRET) {
            return Err(Error::Internal(crate::tls::InternalFault::MissingEmsOffer));
        }
        // Validate the server's choices against the TLS 1.2 subset of the
        // actual advertisement, which can differ from a pinned 1.2 offer.
        groups.retain(|&g| {
            crate::tls::NamedGroup::from_wire(g).is_some_and(crate::tls::NamedGroup::in_tls12)
        });
        let ephemerals = Ephemerals::try_generate(rng, &groups)?;
        let offered = Offered12 {
            offer: Offer12 {
                suites: suites_for_tls12(suites),
                groups,
                schemes,
                ocsp: extensions.contains(&ExtensionType::STATUS_REQUEST),
            },
            random,
            transcript,
            ephemerals,
            prepared_signer,
        };
        let side = Client12 {
            config,
            server_name,
        };
        // Nothing queued: the 1.3 engine already sent the ClientHello.
        let state = ClientState12::ServerHello(Box::new(offered));
        Ok(Engine::at(side, Records12::of_client(), state))
    }
}

impl Client12 {
    /// The ClientHello with all the TLS-1.2-required extensions. Fallible rather than panicking:
    /// the hello carries caller-configured lists, and one that would overflow a
    /// wire length prefix is refused with `Error::Internal`.
    fn hello(&self, random: Random, offer: &Offer12) -> Result<Vec<u8>, Error> {
        let mut extensions: Vec<(ExtensionType, Vec<u8>)> = Vec::new();
        extensions.push(ext::supported_groups_list(&offer.groups));
        extensions.push(ext::signature_algorithms_list(&offer.schemes));
        extensions.extend(ext::certificate_schemes(
            &self.config.plan.certificate_schemes,
        ));
        extensions.push(ext::ec_point_formats());
        extensions.push(ext::renegotiation_info_empty());
        // RFC 7627 §5.1: offer `extended_master_secret` - on every version,
        // the extension is defined for TLS 1.0 through 1.2.
        extensions.push(ext::extended_master_secret_empty());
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
            extensions.push(ext::record_size_limit(
                limit,
                crate::tls::version::Version::Tls12,
            ));
        }
        // RFC 6066 §8: advertise OCSP stapling. The server echoes an empty
        // `status_request` in ServerHello and then sends a
        // `CertificateStatus` handshake message right after `Certificate`.
        if offer.ocsp {
            extensions.push(ext::status_request_ocsp());
        }

        ClientHello {
            legacy_version: ProtocolVersion::TLSv1_2.as_u16(),
            random,
            // Empty: this client resumes nothing.
            session_id: Default::default(),
            cipher_suites: offer.suites.iter().map(|id| id.params().suite).collect(),
            extensions,
        }
        .try_encode()
    }
}

impl Side for Client12 {
    type Records = Records12;
    type State = ClientState12;
    type Handoff = core::convert::Infallible;
    #[cfg(feature = "ureq")]
    const IS_CLIENT: bool = true;

    fn certificate_due(&self, state: &ClientState12) -> Option<CertificateMessageLimit> {
        matches!(state, ClientState12::Certificate(..))
            .then_some(self.config.common.certificate_message)
    }

    fn on_message(
        cx: &mut Cx<'_, Self>,
        state: ClientState12,
        message: Received<'_>,
    ) -> Step<Self> {
        // It means nothing during a handshake, and RFC 5246 §7.4.1.1 excludes it from the
        // transcript.
        if message.kind() == hs_type::HELLO_REQUEST {
            crate::tls::codec::handshake12::empty(Message::HelloRequest, message.body())?;
            return Ok(Progress::Continue(state));
        }
        match state {
            ClientState12::ServerHello(offered) => on_server_hello(cx, *offered, message),
            ClientState12::Certificate(mut running, status) => {
                message.require(hs_type::CERTIFICATE, Due::Certificate)?;
                // Kept unjudged. The chain, the staple that may follow and the
                // caller's verifier are judged together at `ServerKeyExchange`, whose
                // signature is the first use of the leaf key.
                let certificates = Box::new(ServerCertificates {
                    chain: super::peer::server_chain12(message.body())?,
                    ocsp: Vec::new(),
                    crl: None,
                });
                running.transcript.update(message.raw());
                Ok(Progress::Continue(if status {
                    ClientState12::CertificateStatus(running, certificates)
                } else {
                    ClientState12::ServerKeyExchange(running, certificates)
                }))
            }
            ClientState12::CertificateStatus(mut running, mut certificates) => match message.kind()
            {
                hs_type::CERTIFICATE_STATUS => {
                    let whole = Message::CertificateStatus.field(Field::Body);
                    let response = ext::parse_certificate_status(message.body(), whole)?;
                    certificates.ocsp.push(Some(response));
                    running.transcript.update(message.raw());
                    let next = ClientState12::ServerKeyExchange(running, certificates);
                    Ok(Progress::Continue(next))
                }
                // RFC 6066 §8: a server "MAY also choose not to send a
                // CertificateStatus message, even if [it] has sent a
                // status_request extension in the server hello message".
                hs_type::SERVER_KEY_EXCHANGE => {
                    on_server_key_exchange(cx, *running, *certificates, message)
                }
                _ => Err(message.out_of_turn(Due::StatusOrKeyExchange)),
            },
            ClientState12::ServerKeyExchange(running, certificates) => {
                on_server_key_exchange(cx, *running, *certificates, message)
            }
            ClientState12::ServerHelloDone(exchanged, answer) => {
                on_server_hello_done(cx, exchanged, &answer, message)
            }
            ClientState12::Finished(flown) => {
                let Flown12 {
                    keys,
                    mut transcript,
                    server,
                } = *flown;
                let server =
                    PeerFinished::tls12(server, &keys, cx.records, &mut transcript, message)?;
                Established::client12(cx.records, keys, server).map(Progress::Complete)
            }
        }
    }

    /// This client never renegotiates.
    fn on_post_handshake(records: &mut Records12, message: Received<'_>) -> Result<(), Error> {
        if message.kind() != hs_type::HELLO_REQUEST {
            return Err(Fault::AfterFinished(message.name()).into());
        }
        crate::tls::codec::handshake12::empty(Message::HelloRequest, message.body())?;
        records.decline_renegotiation()
    }
}

fn on_server_hello(
    cx: &mut Cx<'_, Client12>,
    offered: Offered12,
    message: Received<'_>,
) -> Step<Client12> {
    const THIS: Message = Message::ServerHello;
    message.require(hs_type::SERVER_HELLO, Due::ServerHello)?;
    let Offered12 {
        offer,
        random: client_random,
        transcript,
        ephemerals,
        prepared_signer,
    } = offered;
    let common = &cx.side.config.common;
    let sh = ServerHello::decode(message.body())?;

    // What we still need to guard against is the server selecting TLS 1.3
    // via the `supported_versions` extension. If we see that, the server
    // thinks it's doing 1.3 - bail.
    if ext::find(&sh.extensions, ExtensionType::SUPPORTED_VERSIONS).is_some() {
        return Err(VersionFault::ServerHello12Extension.into());
    }

    // Only extensions legal in a TLS 1.2 ServerHello that this client
    // offers (RFC 5246 §7.4.1.4). EMS and record limits are checked
    // against the actual offer below, including after a version handoff.
    let unasked = |ty| Err(Fault::Extension(THIS, ty, ExtensionRule::Unasked).into());
    for (ty, data) in &sh.extensions {
        match *ty {
            ExtensionType::EC_POINT_FORMATS => {
                ext::check_ec_point_formats(data, THIS)?;
            }
            ExtensionType::SERVER_NAME => {
                if super::common::sni_host_name(cx.side.server_name.as_ref()).is_none() {
                    return unasked(*ty);
                }
                ext::check_empty(data, THIS, *ty)?;
            }
            ExtensionType::STATUS_REQUEST if !offer.ocsp => return unasked(*ty),
            ExtensionType::ALPN if common.alpn_protocols.is_empty() => {
                return unasked(*ty);
            }
            ExtensionType::ALPN
            | ExtensionType::EXTENDED_MASTER_SECRET
            | ExtensionType::RENEGOTIATION_INFO
            | ExtensionType::RECORD_SIZE_LIMIT
            | ExtensionType::STATUS_REQUEST => (),
            _ => return Err(Fault::Extension(THIS, *ty, ExtensionRule::NotOfTls12).into()),
        }
    }

    // Selected suite must be one we offered AND one we recognise. (The
    // SCSV pseudo-suite 0x5600 is never among those, so a server
    // echoing it as the selected suite gets rejected here.)
    let suite = offer
        .suites
        .iter()
        .find(|id| id.params().suite == sh.cipher_suite)
        .ok_or(Fault::UnofferedSuite12)?
        .params();

    // RFC 5746 §3.4: if the client included `renegotiation_info` (which
    // we always do), the server MUST echo it with an empty body in SH.
    let reneg = ext::find(&sh.extensions, ExtensionType::RENEGOTIATION_INFO)
        .ok_or(Fault::NoSecureRenegotiation)?;
    ext::check_renegotiation_info(reneg, THIS)?;

    let alpn = ext::find(&sh.extensions, ExtensionType::ALPN)
        .map(|body| super::common::check_alpn(body, &common.alpn_protocols, THIS))
        .transpose()?;
    // Optional record_size_limit echo (RFC 8449): the server's value
    // bounds what we send; the value we offered now binds what the server
    // sends under the keys this handshake establishes. An echo we never
    // solicited is an unsupported extension (RFC 5246 §7.4.1.4).
    let limits = if let Some(rsl) = ext::find(&sh.extensions, ExtensionType::RECORD_SIZE_LIMIT) {
        let limit = ext::parse_record_size_limit(rsl, THIS)?;
        let Some(ours) = common.record_size_limit else {
            return unasked(ExtensionType::RECORD_SIZE_LIMIT);
        };
        Some((limit, ours))
    } else {
        None
    };
    // RFC 6066 §8: only a server that echoes an empty `status_request`
    // here may send a `CertificateStatus` right after `Certificate`.
    let status = ext::find(&sh.extensions, ExtensionType::STATUS_REQUEST);
    if let Some(body) = status {
        ext::check_empty(body, THIS, ExtensionType::STATUS_REQUEST)?;
    }
    // Both ClientHello builders offer EMS. Validate the empty echo (RFC 7627 §5.1).
    let extended = ext::find(&sh.extensions, ExtensionType::EXTENDED_MASTER_SECRET);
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
    cx.records.hello_received();
    if let Some((peer, ours)) = limits {
        cx.records.peer_record_size_limit = Some(peer);
        cx.records.inbound_record_size_limit = Some(ours);
    }
    cx.observed.alpn = alpn;
    cx.observed.suite = Some(suite.id);
    let running = Running12 {
        hello: Hello12 {
            suite,
            client_random,
            server_random: sh.random,
            extended: extended.is_some(),
        },
        offer,
        transcript,
        ephemerals,
        prepared_signer,
    };
    let next = ClientState12::Certificate(Box::new(running), status.is_some());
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
        &cx.side.config.common,
        cx.side.server_name.as_ref(),
        (&offer.groups, &offer.schemes),
        &hello,
        &mut transcript,
        message,
    )?;
    cx.observed.peer_signature_scheme = Some(server.scheme());
    cx.observed.group = Some(exchange.group);
    let exchanged = Exchanged12 {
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
) -> Step<Client12> {
    let asked = !matches!(answer, CertificateAnswer12::NotAsked);
    // mTLS: a `CertificateRequest` (RFC 5246 §7.4.4) MAY appear between
    // ServerKeyExchange and ServerHelloDone.
    if message.kind() == hs_type::CERTIFICATE_REQUEST {
        // RFC 5246 §7.4.4 permits exactly one. Every copy of a repeated one would be
        // appended to the
        // transcript, which has no total cap - a
        // server could grow our heap 1:1 with what it sends,
        // indefinitely.
        if asked {
            return Err(Fault::Repeated(Message::CertificateRequest).into());
        }
        let request = CertificateRequest12::decode(message.body())?;
        let answer = answer_to(cx.side.config.common.identity.as_ref(), &request)?;
        exchanged.transcript.update(message.raw());
        let next = ClientState12::ServerHelloDone(exchanged, answer);
        return Ok(Progress::Continue(next));
    }
    let due = if asked {
        Due::ServerHelloDone
    } else {
        Due::HelloDoneOrRequest
    };
    message.require(hs_type::SERVER_HELLO_DONE, due)?;
    let _ = ServerHelloDone::decode(message.body())?;
    exchanged.transcript.update(message.raw());

    // Complete ECDHE and compute the premaster.
    let premaster = exchanged
        .own
        .agree(&exchanged.point, Message::ServerKeyExchange)?;
    let point = crate::tls::crypto::kex::outgoing(exchanged.own.share());
    let Exchanged12 {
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
    let chain = match answer {
        CertificateAnswer12::NotAsked => None,
        CertificateAnswer12::Without => Some(&[][..]),
        CertificateAnswer12::Under(_) => Some(
            prepared_signer
                .as_ref()
                .ok_or(Error::InappropriateState)?
                .identity
                .chain(),
        ),
    };
    let certificate =
        chain.map(|chain| CertificateList::encode(chain, CertificateFormat::Tls12, |_| Vec::new()));
    if let Some(certificate) = &certificate {
        transcript.update(certificate);
    }
    let cke = ClientKeyExchange { point }.encode();
    transcript.update(&cke);
    let key_log = cx.side.config.common.key_log.as_ref();
    let (keys, pair) = Keys12::derive(hello, premaster, &transcript, key_log);

    // CertificateVerify (RFC 5246 §7.4.8) is signed over the raw concatenated handshake
    // messages from CH up to and including ClientKeyExchange - the signer hashes
    // them internally per its scheme.
    let verify = match answer {
        CertificateAnswer12::Under(scheme) => {
            let signature = prepared_signer
                .ok_or(Error::InappropriateState)?
                .sign(
                    ProtocolVersion::TLSv1_2,
                    *scheme,
                    transcript.buffered_bytes(),
                )?
                .ok_or(Error::InappropriateState)?;
            let verify = CertificateVerify {
                scheme: *scheme,
                signature: &signature,
            }
            .encode();
            transcript.update(&verify);
            Some(verify)
        }
        CertificateAnswer12::NotAsked | CertificateAnswer12::Without => None,
    };
    for message in certificate.iter().chain([&cke]).chain(&verify) {
        cx.records.emit_handshake(message)?;
    }

    // ChangeCipherSpec is outside the transcript. Everything after it is protected, starting
    // with our Finished, and the server's comes under the other key.
    cx.records.change_write_key(pair.client)?;
    cx.records.expect_change(pair.server)?;
    let finished = keys.finished(Sender::Client, &transcript);
    send(cx.records, &mut transcript, &finished)?;
    let flown = Flown12 {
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
    let cert_type = match own.key() {
        SigningKey::Rsa(_) => crate::tls::codec::handshake12::RSA_SIGN,
        SigningKey::Ecdsa(_) => crate::tls::codec::handshake12::ECDSA_SIGN,
        SigningKey::MlDsa(_) | SigningKey::External { .. } => {
            return Err(Error::UnsupportedKeyType);
        }
    };
    // RFC 5246 §7.4.4: the list is for our certificates as well. To send others
    // would reveal in the clear who we are, and can end a handshake that goes on
    // without a certificate. A server that accepts more than it lists loses by
    // this, but nothing tells it from the other kind.
    if !request.cert_types.contains(&cert_type) || !own.chain_is_listed(&request.sig_schemes) {
        return Ok(CertificateAnswer12::Without);
    }
    let scheme = own.negotiate(crate::tls::version::Version::Tls12, &request.sig_schemes);
    Ok(scheme.map_or(CertificateAnswer12::Without, |scheme| {
        CertificateAnswer12::Under(scheme)
    }))
}

#[cfg(test)]
mod tests;
