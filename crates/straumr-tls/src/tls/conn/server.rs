//! The TLS 1.3 server handshake state machine.
//!
//! [`ServerConnection`] consumes a `ClientHello`, selects a cipher suite and
//! key-exchange group, and emits the server flight (`ServerHello`, then the
//! encrypted `EncryptedExtensions`, `Certificate`, `CertificateVerify`,
//! `Finished`). It then verifies the client's `Finished` and switches to the
//! application traffic keys.

use super::common::{CloseReason, Closed};
use super::common::{Engine13, drive13};
use super::record13::{ConnectionCore, TrafficSecrets};
use crate::tls::SupportedCipherSuite;
#[cfg(test)]
use crate::tls::codec::CipherSuite;
use crate::tls::codec::extension as ext;
use crate::tls::codec::offer::{DecodedHello, OfferedHello};
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, ClientHello, EncryptedExtensions,
    ExtensionType, Finished, HRR_RANDOM, NamedGroup, Random, ServerHello, SignatureScheme, hs_type,
    read_handshake,
};
use crate::tls::crypto::{
    KeySchedule, Secret, SuiteParams, certificate_verify_content, finished_verify_data, kex,
    tls_exporter,
};
use crate::tls::plan::{CertificateRequestPlan, ServerPlan};
use crate::tls::{
    AlertDescription, Due, Error, ExtensionRule, HandshakeField as Field,
    HandshakeMessage as Message, Negotiated, ProtocolFault as Fault, ProtocolVersion, SigningKey,
    VersionFault,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
#[cfg(test)]
use straumr_crypto::ec::BoxedEcdsaPrivateKey;
#[cfg(test)]
use straumr_crypto::ec::x25519::X25519PrivateKey;
#[cfg(test)]
use straumr_crypto::ec::{BoxedEcdhPrivateKey, CurveId};
use straumr_crypto::rng::RngCore;
#[cfg(test)]
use straumr_crypto::rsa::BoxedRsaPrivateKey;

use std::sync::Arc;

use crate::tls::limits::REJECTED_EARLY_DATA_BUDGET;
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
    pub fn with_rsa(cert_chain: Vec<Vec<u8>>, key: BoxedRsaPrivateKey) -> Self {
        Self::from_key(cert_chain, SigningKey::Rsa(key))
    }

    /// A configuration presenting `cert_chain` (leaf first) and signing with an
    /// ECDSA private `key` (the scheme follows the key's curve).
    #[cfg(test)]
    pub fn with_ecdsa(cert_chain: Vec<Vec<u8>>, key: BoxedEcdsaPrivateKey) -> Self {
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

/// The server handshake progress.
#[derive(PartialEq, Eq)]
enum State {
    WaitClientHello,
    /// After emitting HelloRetryRequest in response to CH1; expect CH2.
    /// On entry the transcript holds `message_hash(Hash(CH1)) || HRR`
    /// (RFC 8446 §4.4.1) and a snapshot of CH1's immutable fields is
    /// stashed in `Retry::Requested` for the CH2 vs CH1 comparison
    /// mandated by RFC 8446 §4.1.4.
    WaitClientHelloRetry,
    /// mTLS: after our Finished, expect the client's `Certificate` next.
    WaitClientCertificate,
    /// mTLS: after the client's `Certificate`, expect `CertificateVerify`.
    /// Skipped if the client presented an empty Certificate (and our policy
    /// is non-required).
    WaitClientCertVerify,
    WaitClientFinished,
    /// External-signing pause: the server flight is built through Certificate
    /// and is waiting for the caller to supply the `CertificateVerify`
    /// signature via `provide_signature`, after which the flight is finished
    /// (CertificateVerify + Finished) and the state advances.
    AwaitingCertVerifySignature,
    Connected,
    Closed(Closed),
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

/// Only the second ClientHello needs the original hello and requested group.
enum Retry {
    Requested {
        group: NamedGroup,
        first: alloc::boxed::Box<Ch1Immutable>,
    },
    Completed,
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
mod retry_tests {
    use super::*;

    #[test]
    fn retry_keeps_unknown_extensions_and_psk_order() {
        let snapshot = |ch: &ClientHello| {
            Ch1Immutable::from_ch(ch.clone(), OfferedHello::parse(ch).identities().unwrap())
        };
        let psk = |id: u8| ext::client_pre_shared_key(&[(&[id], 32)]);
        let mut hello = ClientHello {
            legacy_version: 0x0303,
            random: [1; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite(0x1301)],
            extensions: alloc::vec![(ExtensionType(0xff11), alloc::vec![7]), psk(3)],
        };
        let first = snapshot(&hello);
        // RFC 8446 §4.1.4. Check the snapshot itself as well, since
        // the later legacy_version check gives the same alert on the wire.
        let mut changed = hello.clone();
        changed.legacy_version -= 1;
        assert_eq!(
            first.verify_ch2_matches(&snapshot(&changed), false, 32),
            Err(Fault::RetryChanged(Field::LegacyVersion).into())
        );
        let lost = || Err(Fault::RetryPskLost.into());
        let left = || Err(Fault::RetryPskLeft.into());
        hello.extensions[1] = psk(4);
        assert_eq!(
            first.verify_ch2_matches(&snapshot(&hello), false, 32),
            lost()
        );
        hello.extensions[1] = (ExtensionType::PADDING, alloc::vec![0;16]);
        assert_eq!(
            first.verify_ch2_matches(&snapshot(&hello), false, 32),
            lost()
        );
        first
            .verify_ch2_matches(&snapshot(&hello), false, 48)
            .unwrap();
        hello.extensions[1] = psk(3);
        first
            .verify_ch2_matches(&snapshot(&hello), false, 32)
            .unwrap();
        let several = |ids: &[u8]| {
            let ids: Vec<[u8; 1]> = ids.iter().map(|&id| [id]).collect();
            let offered: Vec<(&[u8], usize)> = ids.iter().map(|id| (&id[..], 32)).collect();
            ext::client_pre_shared_key(&offered)
        };
        let mut ordered = hello.clone();
        ordered.extensions[1] = several(&[3, 4]);
        let two = snapshot(&ordered);
        two.verify_ch2_matches(&snapshot(&ordered), false, 32)
            .unwrap();
        for (ids, hash_len, expected) in [
            (&[4, 3][..], 32, lost()),
            (&[4, 3], 48, left()),
            (&[3, 4, 5], 32, left()),
            (&[4], 32, lost()),
            (&[4], 48, Ok(())),
        ] {
            ordered.extensions[1] = several(ids);
            assert_eq!(
                two.verify_ch2_matches(&snapshot(&ordered), false, hash_len),
                expected,
                "{ids:?}"
            );
        }
        hello.extensions[0].1[0] = 8;
        let changed = Fault::RetryChanged(Field::Extension(ExtensionType(0xff11)));
        assert_eq!(
            first.verify_ch2_matches(&snapshot(&hello), false, 32),
            Err(changed.into())
        );
    }

    /// The field that is named is the first that differs, and an extension only as far as the
    /// two lists have the same types.
    #[test]
    fn the_first_change_is_named() {
        type Change = fn(&mut ClientHello);
        const A: ExtensionType = ExtensionType(1);
        const B: ExtensionType = ExtensionType(2);
        let first = ClientHello {
            legacy_version: 0x0303,
            random: [1; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite(1), CipherSuite(2)],
            extensions: alloc::vec![(A, Vec::new()), (B, Vec::new())],
        };
        assert_eq!(first_change(&first, &first), None);
        // Each is made on top of those behind it, and is the one that is told.
        let changes: [(Change, Field); 9] = [
            (
                |ch| ch.extensions.push((ExtensionType(3), Vec::new())),
                Field::Extensions,
            ),
            (|ch| ch.extensions.truncate(1), Field::Extensions),
            (
                |ch| ch.extensions = alloc::vec![(A, Vec::new()), (B, alloc::vec![1])],
                Field::Extension(B),
            ),
            (|ch| ch.extensions.swap(0, 1), Field::Extensions),
            (
                |ch| ch.extensions = alloc::vec![(A, alloc::vec![1])],
                Field::Extension(A),
            ),
            (|ch| ch.cipher_suites.reverse(), Field::CipherSuites),
            (|ch| ch.session_id.push(1), Field::SessionId),
            (|ch| ch.random[0] ^= 1, Field::Random),
            (|ch| ch.legacy_version -= 1, Field::LegacyVersion),
        ];
        let mut second = first.clone();
        for (change, field) in changes {
            change(&mut second);
            assert_eq!(first_change(&first, &second), Some(field));
        }
    }
}

/// What checking the client's Finished needs, derived together at the end
/// of our flight: the client handshake and application traffic
/// secrets, and our application traffic secret (whose key our Finished already
/// installed for writing). Kept in a box and used where it is, like
/// [`PendingServerFlight`]: a secret that is moved away stays behind as well, in a
/// connection that can live long.
struct ClientFinishKeys {
    handshake_secret: Secret,
    application_secret: Secret,
    server_application_secret: Secret,
}

/// State stashed while the server flight is suspended awaiting an external
/// `CertificateVerify` signature (see [`SigningKey::External`]). Holds the bytes
/// the caller must sign plus everything `finish_server_flight` needs once the
/// signature arrives - the flight cannot be re-derived from scratch.
struct PendingServerFlight {
    /// Negotiated signature scheme for the `CertificateVerify` message.
    scheme: SignatureScheme,
    /// The signature input (TLS 1.3 CertificateVerify content) the caller signs.
    content: Vec<u8>,
    /// Server handshake-traffic secret (for `send_finished`).
    shts: Secret,
    /// Client handshake-traffic secret (retained for `client_hs_secret`).
    chts: Secret,
    /// The key schedule, parked at the handshake stage, advanced to master in
    /// `finish_server_flight`.
    ks: KeySchedule,
    /// ClientHello random, for key-log labelling.
    ch_random: [u8; 32],
}

/// A TLS 1.3 server connection.
pub struct ServerConnection<R: RngCore + straumr_crypto::rng::CryptoRng> {
    core: ConnectionCore,
    config: alloc::sync::Arc<ServerConfig>,
    rng: R,
    state: State,
    opening: Option<alloc::boxed::Box<DecodedHello>>,

    /// Fixed by the first ServerHello, including a HelloRetryRequest.
    suite: Option<SuiteParams>,
    /// What checking the client's Finished needs, set together once our
    /// flight is out and consumed by that check.
    client_finish: Option<Box<ClientFinishKeys>>,
    /// `exporter_master_secret` for the application-layer Exporter API.
    exporter_secret: Option<Secret>,
    /// ALPN protocol the server picked from the client's offer.
    alpn_negotiated: Option<Vec<u8>>,
    /// SNI host_name parsed from the ClientHello `server_name` extension
    /// (RFC 6066 §3). `None` if the client did not send the extension.
    /// Surfaced via [`peer_server_name`](Self::peer_server_name) so the
    /// caller can route on the requested hostname.
    peer_server_name: Option<alloc::string::String>,
    /// Signature scheme negotiated for our `CertificateVerify` (the key's fixed
    /// scheme, or - for an external key - the first advertised scheme the
    /// client also offered). Set while processing the ClientHello.
    negotiated_sig_scheme: Option<SignatureScheme>,
    /// External-signing continuation: when an [`SigningKey::External`] key is in
    /// use, the server flight is built through Certificate, the
    /// `CertificateVerify` input + the state needed to finish the flight is
    /// stashed here, and the engine yields. `provide_signature` consumes it.
    pending_flight: Option<Box<PendingServerFlight>>,
    /// mTLS: the client's certificate chain (leaf first) after parsing its
    /// `Certificate` message. Empty if the client offered no cert.
    client_cert_chain: Option<crate::tls::CertChain>,
    /// mTLS: the client's leaf public key, recovered from the chain.
    client_leaf_key: Option<straumr_crypto::keys::AnyPublicKey>,
    /// The `SignatureScheme` the peer's handshake signature carried and
    /// verified under (its `CertificateVerify`), for the negotiated-parameter
    /// report. `None` until then, and on a connection without client
    /// authentication.
    peer_signature_scheme: Option<SignatureScheme>,
    #[cfg(test)]
    server_hs_secret: Option<Secret>,

    /// Whether the client advertised `status_request` (OCSP stapling, RFC
    /// 6066 §8) in its `ClientHello`. Gates emission of the per-cert
    /// `status_request` extension on the leaf `CertificateEntry`
    /// (RFC 8446 §4.4.2.1); takes effect only when `config.common.stapled_ocsp_response`
    /// is also set.
    peer_offered_ocsp_staple: bool,
    /// Whether the client asked for a stapled CRL. Not looked at without one
    /// to staple.
    peer_requested_crl: bool,

    hrr: Option<Retry>,
    /// The group of the key share the ServerHello answered, once fixed.
    negotiated_group: Option<NamedGroup>,
}

impl<R: RngCore + straumr_crypto::rng::CryptoRng> ServerConnection<R> {
    /// Creates a server awaiting a `ClientHello`. `rng` supplies the server
    /// random, the ephemeral key share, and (for RSA) the PSS salt.
    /// The configuration is shared, unchanged, by every connection built
    /// from the same `Arc`.
    pub fn new(config: impl Into<alloc::sync::Arc<ServerConfig>>, rng: R) -> Self {
        ServerConnection {
            // RFC 8446 §5: a change_cipher_spec record received before the
            // first ClientHello is an unexpected record type, not middlebox
            // noise.
            core: ConnectionCore::new_server(),
            config: config.into(),
            rng,
            state: State::WaitClientHello,
            opening: None,
            negotiated_sig_scheme: None,
            pending_flight: None,
            suite: None,
            client_finish: None,
            exporter_secret: None,
            alpn_negotiated: None,
            peer_server_name: None,
            client_cert_chain: None,
            client_leaf_key: None,
            peer_signature_scheme: None,
            #[cfg(test)]
            server_hs_secret: None,
            peer_offered_ocsp_staple: false,
            peer_requested_crl: false,

            hrr: None,
            negotiated_group: None,
        }
    }

    /// [`new`](Self::new), for a ClientHello that was read before its version was known.
    pub(crate) fn opened(
        config: alloc::sync::Arc<ServerConfig>,
        rng: R,
        opened: super::Opened,
    ) -> Self {
        let mut server = Self::new(config, rng);
        server.core.io = opened.io;
        server.opening = Some(alloc::boxed::Box::new(opened.offer));
        server
    }

    /// Emit a HelloRetryRequest (RFC 8446 §4.1.4) asking the client to retry
    /// CH with a `key_share` for `selected_group`. The current transcript
    /// already contains CH1 (the caller appended it before invoking this
    /// helper); we rewrite that to `message_hash(Hash(CH1))` per §4.4.1 and
    /// then feed the HRR bytes. The connection is left in
    /// `State::WaitClientHelloRetry` with `Retry::Requested` snapshotted for
    /// CH2 validation.
    fn emit_hello_retry_request(
        &mut self,
        ch: ClientHello,
        identities: Vec<(Vec<u8>, usize)>,
        suite: SuiteParams,
        selected_group: NamedGroup,
    ) -> Result<(), Error> {
        debug_assert!(
            !matches!(self.state, State::WaitClientHelloRetry),
            "second HelloRetryRequest attempted",
        );
        if matches!(self.state, State::WaitClientHelloRetry) {
            return Err(Error::Internal(crate::tls::InternalFault::SecondRetry));
        }

        // The transcript already had `set_alg(suite.hash)` called and CH1's
        // raw bytes appended by `process_client_hello` immediately before
        // it ran the HRR pre-check, so the rewrite below sees a
        // well-formed `Hash(CH1)`.
        // RFC 8446 §4.4.1: rewrite the transcript so that subsequent hashes
        // see `message_hash(Hash(CH1)) || HRR || ...`. This MUST happen
        // before we feed HRR bytes.
        self.core.transcript.replace_with_message_hash()?;

        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: ch.session_id.clone(),
            cipher_suite: suite.suite,
            extensions: alloc::vec![
                ext::hrr_key_share(selected_group),
                ext::server_supported_versions(),
            ],
        }
        .encode();

        self.core.emit_handshake(&hrr);
        // RFC 8446 §D.4: right after our first handshake message, which is
        // this one, for a client in middlebox compatibility mode.
        if !ch.session_id.is_empty() {
            self.core.emit_ccs();
        }

        // Stash CH1's binding so we can validate CH2 against it, the suite
        // we picked, and the group we asked for.
        self.hrr = Some(Retry::Requested {
            group: selected_group,
            first: alloc::boxed::Box::new(Ch1Immutable::from_ch(ch, identities)),
        });
        self.suite = Some(suite);
        self.state = State::WaitClientHelloRetry;
        Ok(())
    }

    /// The peer's certificate chain in wire order (DER), leaf first. Empty
    /// before the client's `Certificate` message arrives (and on connections
    /// where the server did not request client authentication).
    pub fn peer_certificates(&self) -> Option<&crate::tls::CertChain> {
        self.client_cert_chain.as_ref()
    }

    /// The IANA `SignatureScheme` code point of the peer's verified
    /// handshake signature, once verified (mTLS only).
    pub fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.peer_signature_scheme
    }

    /// The key-exchange group the ServerHello's `key_share` answered, once
    /// the ClientHello has been processed.
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.negotiated_group
    }

    /// `true` when this server sent a HelloRetryRequest (RFC 8446 §4.1.4).
    pub fn hello_retry_request_sent(&self) -> bool {
        self.hrr.is_some()
    }

    /// Number of post-handshake `KeyUpdate` messages received from the client.
    pub fn peer_key_updates(&self) -> u64 {
        self.core.traffic().map_or(0, TrafficSecrets::received)
    }

    /// Number of `KeyUpdate` messages this server has sent.
    pub fn sent_key_updates(&self) -> u64 {
        self.core.traffic().map_or(0, TrafficSecrets::sent)
    }

    /// RFC 8449: `true` when the client offered `record_size_limit` and this
    /// server echoed it.
    pub fn record_size_limit_negotiated(&self) -> bool {
        self.core.record_size_limits().1.is_some()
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

    /// The ALPN protocol picked from the client's offer, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_negotiated.as_deref()
    }

    /// SNI host_name the client offered in the `server_name` extension
    /// (RFC 6066 §3). `None` if the client did not send the extension.
    /// Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&str> {
        self.peer_server_name.as_deref()
    }

    /// IANA cipher-suite identifier of the negotiated suite, available
    /// once `ServerHello` has been emitted (i.e. `self.suite` is set).
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.suite.map(|s| s.id)
    }

    /// The `SignatureScheme` this server signs (or signed) its
    /// `CertificateVerify` under, chosen against the client's
    /// `signature_algorithms` when the ClientHello was processed. `None`
    /// before that point.
    #[cfg(test)]
    pub(crate) fn negotiated_signature_scheme(&self) -> Option<SignatureScheme> {
        self.negotiated_sig_scheme
    }

    /// Test whether the exporter secret is available after our flight.
    #[cfg(test)]
    pub fn exporter_master_secret(&self) -> Option<Vec<u8>> {
        self.exporter_secret.as_ref().map(|s| s.as_slice().to_vec())
    }

    /// TLS 1.3 application-layer Exporter (RFC 8446 §7.5 / RFC 5705) -
    /// symmetric to `ClientConnection::tls_exporter`.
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
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        tls_exporter(suite.hash, ems, label, context, out)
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

    /// Test hook: fast-forward the write-side record sequence counter.
    #[cfg(test)]
    pub(crate) fn set_write_seq_for_test(&mut self, seq: u64) {
        self.core.set_write_seq_for_test(seq);
    }

    /// Test hook: the write-side record sequence number, if keys are in.
    #[cfg(test)]
    pub(crate) fn write_seq_for_test(&self) -> Option<u64> {
        self.core.write_seq()
    }

    /// Test hook: bytes still buffered in the handshake transcript. Zero once
    /// the transcript has been sealed at the `Connected` transition.
    #[cfg(test)]
    pub(crate) fn transcript_len_for_test(&self) -> usize {
        self.core.transcript.buffered_len()
    }

    /// Test hook: inject one decoded handshake message straight into the
    /// state machine, bypassing the record layer. Used to exercise ordering
    /// rules a well-behaved peer's record stream cannot reach.
    #[cfg(test)]
    pub(crate) fn handle_handshake_for_test(&mut self, msg: &[u8]) -> Result<(), Error> {
        self.dispatch_handshake(msg)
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
    pub fn send_close_notify(&mut self) -> Result<(), Error> {
        if let Err(error) = self.core.send_close_notify() {
            self.close(CloseReason::Failed);
            return Err(error);
        }
        // The rest of a flight that waits for a signature could not follow it, and a
        // handshake that is not complete never will be. Only the key for the client's
        // records is still of use, to hear how it ends.
        self.pending_flight = None;
        if self.is_handshaking() {
            self.client_finish = None;
            self.exporter_secret = None;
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

    /// Test/internal hook: emit an arbitrary post-handshake handshake message
    /// (e.g. a `NewSessionTicket`) under the application traffic key.
    ///
    /// Only valid once the handshake completes; the caller is responsible for
    /// building a syntactically valid handshake message body.
    #[cfg(test)]
    pub(crate) fn emit_post_handshake(&mut self, message: &[u8]) {
        debug_assert!(matches!(self.state, State::Connected));
        self.core.emit_handshake(message);
    }

    /// Parks the connection in [`State::Closed`]: every failure, fatal
    /// alert and `close_notify` path funnels through here. The secrets go with
    /// the engine, which a connection drops when it fails. A server flight
    /// suspended for an external `CertificateVerify` signature is dropped
    /// with it - once the connection is dead, a late `provide_signature`
    /// must not be able to emit CertificateVerify + Finished and revive
    /// the state machine (see [`Self::provide_signature`]).
    fn close(&mut self, reason: CloseReason) {
        if !matches!(self.state, State::Closed(_)) {
            self.state = State::Closed(Closed {
                reason,
                completed: self.is_handshake_complete(),
            });
        }
        self.pending_flight = None;
    }

    /// Processes all buffered records, advancing the handshake.
    pub fn process_new_packets(&mut self) -> Result<(), Error> {
        drive13(self)
    }

    fn dispatch_handshake(&mut self, msg: &[u8]) -> Result<(), Error> {
        let (msg_type, body) = read_handshake(msg)?;
        match self.state {
            State::WaitClientHello => self.on_client_hello(msg_type, body, msg),
            State::WaitClientHelloRetry => self.on_client_hello_retry(msg_type, body, msg),
            State::WaitClientCertificate => self.on_client_certificate(msg_type, body, msg),
            State::WaitClientCertVerify => self.on_client_cert_verify(msg_type, body, msg),
            State::WaitClientFinished => self.on_client_finished(msg_type, body, msg),
            State::Connected => self.on_post_handshake(msg_type, body),
            State::AwaitingCertVerifySignature => {
                Err(Fault::BeforeServerFinished(Message::of(msg_type)).into())
            }
            State::Closed(_) => Err(Fault::AfterEnd(Message::of(msg_type)).into()),
        }
    }

    /// Handles post-handshake messages (RFC 8446 §4.6) on the server side.
    /// Only `KeyUpdate` is accepted from the client; anything else, including
    /// post-handshake `Certificate` / `CertificateVerify`, is unexpected.
    fn on_post_handshake(&mut self, msg_type: u8, body: &[u8]) -> Result<(), Error> {
        match msg_type {
            hs_type::KEY_UPDATE => self.core.receive_key_update(body),
            _ => Err(Fault::AfterFinished(Message::of(msg_type)).into()),
        }
    }

    #[cfg(test)]
    pub(in crate::tls) fn emit_key_update_for_test(&mut self) -> Result<(), Error> {
        self.core.emit_key_update_for_test()
    }

    /// An update as one that answers every request sends it.
    #[cfg(test)]
    pub(super) fn emit_eager_key_update_for_test(&mut self) {
        self.core.emit_eager_key_update_for_test();
    }

    /// Requests a key update from the peer; symmetric to
    /// [`ClientConnection::request_key_update`](super::ClientConnection::request_key_update).
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        if self.state != State::Connected {
            return Err(Error::InappropriateState);
        }
        self.core.request_key_update()
    }

    /// Initial CH dispatcher: handles the very first ClientHello on a
    /// connection (state `WaitClientHello`).
    fn on_client_hello(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        self.process_client_hello(msg_type, body, raw, false)
    }

    /// Post-HelloRetryRequest CH2 dispatcher: handles the retry ClientHello
    /// (state `WaitClientHelloRetry`).
    fn on_client_hello_retry(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        self.process_client_hello(msg_type, body, raw, true)
    }

    fn process_client_hello(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
        is_retry: bool,
    ) -> Result<(), Error> {
        if msg_type != hs_type::CLIENT_HELLO {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::ClientHello).into());
        }

        self.core.require_handshake_boundary(Message::ClientHello)?;
        let offer = match self.opening.take() {
            Some(offer) => *offer,
            None => DecodedHello::decode(body)?,
        };
        let ch = &offer.hello;
        let fields = OfferedHello::parse(ch);
        let missing = |ty| Fault::Extension(Message::ClientHello, ty, ExtensionRule::Missing);
        let early_data = fields.early_data()?;
        // RFC 8446 §5: from the first ClientHello on, a peer in middlebox-
        // compatibility mode may send a dummy change_cipher_spec (it does so
        // right after CH2 following an HRR); drop those until its Finished.
        self.core.hello_received();

        // RFC 8446 §4.1.4: CH2 after HRR must echo CH1 unmodified except for
        // the narrow list of permitted edits (key_share narrowed to the
        // requested group, early_data removed, PSKs trimmed and their binders
        // recomputed, optional padding). Compare the snapshot we stashed at
        // HRR-emit time; any drift kills the handshake with
        // `illegal_parameter`.
        let retry_selection = if is_retry {
            let Some(Retry::Requested { group, first }) = self.hrr.as_ref() else {
                return Err(Error::Internal(crate::tls::InternalFault::MissingRetry));
            };
            let suite = self.suite.ok_or(Error::Internal(
                crate::tls::InternalFault::MissingRetrySuite,
            ))?;
            let hash_len = suite.hash.output_len();
            // CH1 necessarily had key_share for us to request a retry.
            if !fields.has_shares() {
                return Err(missing(ExtensionType::KEY_SHARE).into());
            }
            let identities = fields.identities()?;
            let retry = Ch1Immutable::from_ch(ch.clone(), identities);
            first.verify_ch2_matches(&retry, early_data, hash_len)?;
            let group = *group;
            self.hrr = Some(Retry::Completed);
            Some((group, suite))
        } else {
            None
        };

        // CH2's identities were checked against CH1 above, before the
        // extension order check. Only CH1 can lead to a new snapshot.
        fields.check_psk_order()?;
        let identities = if is_retry {
            Vec::new()
        } else {
            fields.identities()?
        };
        if !offer.offers_tls13()? {
            return Err(VersionFault::NoTls13Offered.into());
        }

        // On retry, we reuse the suite picked at CH1 - the §4.1.4 immutability
        // check guarantees CH2's `cipher_suites` is byte-identical to CH1's, so
        // re-negotiation would produce the same result, but using the cached
        // value avoids any risk of drift.
        let suite = if let Some((_, suite)) = retry_selection {
            suite
        } else {
            super::choose_suite(
                &self.config.cipher_suites,
                |sp| sp.suite,
                &ch.cipher_suites,
                self.config.common.prefer_client_order,
            )
            .ok_or(Error::NothingInCommon(Negotiated::CipherSuite))?
        };

        offer.check_legacy13()?;
        // A well-formed PSK-only offer leaves this certificate server
        // with no key exchange.
        let exchange = fields
            .key_exchange13()?
            .ok_or(Error::NothingInCommon(Negotiated::PskOnly))?;
        // The client must accept a signature scheme our key can produce. For an
        // external key this picks the first advertised scheme the client
        // offered; for an in-process key it is the key's fixed scheme. The
        // choice is stashed so the CertificateVerify step reuses it.
        // RFC 8446 §4.2.3: a server authenticating with a certificate MUST
        // abort with `missing_extension` when `signature_algorithms` is
        // absent, which a client that counts on its PSK may do.
        let offered = fields
            .signatures()?
            .ok_or(missing(ExtensionType::SIGNATURE_ALGORITHMS))?;
        let scheme = self
            .config
            .negotiate_sig_scheme(&offered)
            .ok_or(Error::NothingInCommon(Negotiated::SignatureScheme))?;
        self.negotiated_sig_scheme = Some(scheme);

        self.peer_server_name = fields.server_name()?;
        let alpn = super::common::select_alpn(
            fields.alpn()?.as_deref(),
            &self.config.common.alpn_protocols,
            ProtocolVersion::TLSv1_3,
        )?;

        // record_size_limit: parse the peer's advertisement. RFC 8449 §4: a
        // server MUST NOT reject a value above the protocol maximum (the
        // client may be advertising for an extension we don't know); it is
        // clamped to 2^14 + 1 instead.
        if let Some(limit) = fields.record_limit()? {
            self.core.set_peer_record_size_limit(limit);
        }

        // RFC 6066 §8: detect OCSP-stapling opt-in. We check the body
        // shape unconditionally and remember the offer; emission of the
        // staple is gated on `config.common.stapled_ocsp_response` being set.
        self.peer_offered_ocsp_staple = fields.ocsp()?;

        // The code point is private, so without a CRL to staple another
        // program's use of it is none of our business.
        self.peer_requested_crl = self.config.stapled_crl.is_some() && fields.crl()?;

        // On retry, `set_alg` was already called at CH1 time and the
        // transcript already holds `message_hash(Hash(CH1)) || HRR`; we just
        // append CH2 here. RFC 8446 §4.4.1 fixes this ordering.
        if !is_retry {
            self.core.transcript.set_alg(suite.hash);
        }
        self.core.transcript.update(raw);

        // The group: the best of ours that the client supports, shared or not
        // (RFC 8446 §4.1.1). After a retry it is the one we asked for.
        let shares = exchange.shares;
        let group = match retry_selection {
            // CH2 MUST carry exactly one share, for that group (RFC 8446
            // §4.2.8).
            Some((asked, _)) => {
                let [(group, _)] = &shares[..] else {
                    return Err(Fault::RetryShareCount.into());
                };
                if *group != asked {
                    return Err(Fault::RetryShareGroup.into());
                }
                asked
            }
            None => {
                let supported = exchange.groups;
                let mut ours = self.config.groups.iter().copied();
                ours.find(|g| supported.contains(g))
                    .ok_or(Error::NothingInCommon(Negotiated::Group))?
            }
        };
        // In answer to CH1: CH2 cannot offer early data (see above).
        self.skip_early_data(early_data);
        let Some((_, client_pub)) = shares.iter().find(|(g, _)| *g == group) else {
            return self.emit_hello_retry_request(offer.hello, identities, suite, group);
        };
        self.start_server_flight(ch, suite, scheme, alpn, group, client_pub)
    }

    fn start_server_flight(
        &mut self,
        ch: &ClientHello,
        suite: SuiteParams,
        scheme: SignatureScheme,
        alpn: Option<Vec<u8>>,
        group: NamedGroup,
        client_pub: &[u8],
    ) -> Result<(), Error> {
        self.negotiated_group = Some(group);

        // Server random and ephemeral key share.
        let mut random: Random = [0u8; 32];
        self.rng
            .try_fill_bytes(&mut random)
            .map_err(Error::Entropy)?;
        let (server_pub, shared) = kex::tls13::server(group, client_pub, &mut self.rng)?;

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
        let mut ks = KeySchedule::new(suite.hash);
        ks.enter_handshake(shared.as_slice());
        self.core.emit_handshake(&server_hello);
        self.suite = Some(suite);

        let th = self.core.transcript.current_hash()?;
        let chts = ks.client_handshake_traffic_secret(th.as_slice());
        let shts = ks.server_handshake_traffic_secret(th.as_slice());

        if let Some(key_logger) = self.config.common.key_log.as_ref() {
            key_logger.log_handshake_secrets(&ch.random, chts.as_slice(), shts.as_slice());
        }

        self.core.set_write(suite.crypter(&shts));
        let inbound_limit = self
            .config
            .common
            .record_size_limit
            .filter(|_| self.core.record_size_limits().0.is_some());
        self.core.install_handshake_read(
            Message::ClientHello,
            suite.crypter(&chts),
            inbound_limit,
        )?;
        // Unless it went out behind the HelloRetryRequest.
        if self.hrr.is_none() || ch.session_id.is_empty() {
            self.core.emit_ccs();
        }

        // Encrypted server flight. With mTLS we also emit CertificateRequest
        // after EE (RFC 8446 §4.3.2).
        self.alpn_negotiated = alpn;
        self.send_encrypted_extensions();
        if self.config.common.client_auth.is_some() {
            self.send_certificate_request();
        }
        self.send_certificate();
        // CertificateVerify. The signature input is the transcript hash
        // through Certificate. For an external key we stash the flight
        // continuation and yield - the caller signs the input and resumes
        // via `provide_signature`; the rest of the flight (CertificateVerify
        // + Finished + key install) runs then. For an in-process key we
        // sign inline and continue.
        let th = self.core.transcript.current_hash()?;
        let content = certificate_verify_content(true, th.as_slice());
        if matches!(self.config.identity.key, SigningKey::External { .. }) {
            self.pending_flight = Some(Box::new(PendingServerFlight {
                scheme,
                content,
                shts,
                chts,
                ks,
                ch_random: ch.random,
            }));
            self.state = State::AwaitingCertVerifySignature;
            return Ok(());
        }
        let sig = self.config.identity.key.sign(
            ProtocolVersion::TLSv1_3,
            scheme,
            &content,
            Some(&mut self.rng),
        )?;
        self.emit_certificate_verify(scheme, &sig);
        self.finish_server_flight(&shts, &chts, &mut ks, ch.random)
    }

    /// RFC 8446 §4.2.10: a client that offers early data is already sending it,
    /// right behind its ClientHello, and we have no key for it. A server that
    /// declines it has to skip past those records rather than fail on the first
    /// one, or every client that resumes elsewhere would be refused here
    /// instead of getting its ordinary handshake.
    fn skip_early_data(&mut self, early_data: bool) {
        if early_data {
            self.core
                .skip_rejected_early_data(REJECTED_EARLY_DATA_BUDGET);
        }
    }

    /// Builds and emits the `CertificateVerify` handshake message from a
    /// negotiated `scheme` and the produced `signature` bytes (RFC 8446 §4.4.3).
    fn emit_certificate_verify(&mut self, scheme: SignatureScheme, signature: &[u8]) {
        let msg = CertificateVerify { scheme, signature }.encode();
        self.core.emit_handshake(&msg);
    }

    /// The flight tail shared by the inline and external-signing paths: sends
    /// the server `Finished`, derives the 1-RTT application secrets over
    /// `Hash(CH..server Finished)`, installs the server write key, stores the
    /// per-connection secrets/schedule, and advances the handshake state.
    fn finish_server_flight(
        &mut self,
        shts: &Secret,
        chts: &Secret,
        ks: &mut KeySchedule,
        ch_random: [u8; 32],
    ) -> Result<(), Error> {
        let suite = self.suite.ok_or(Error::InappropriateState)?;
        self.send_finished(suite, shts)?;
        // CertificateVerify and Finished must be queued before the flight
        // counts as sent.
        self.core.check_write_error()?;

        // Derive application traffic secrets over Hash(CH..server Finished).
        ks.enter_master();
        let th_app = self.core.transcript.current_hash()?;
        let cats = ks.client_application_traffic_secret(th_app.as_slice());
        let sats = ks.server_application_traffic_secret(th_app.as_slice());
        let ems = ks.exporter_master_secret(th_app.as_slice());
        if let Some(key_logger) = self.config.common.key_log.as_ref() {
            key_logger.log_application_secrets(
                &ch_random,
                cats.as_slice(),
                sats.as_slice(),
                ems.as_slice(),
            );
        }
        self.exporter_secret = Some(ems);

        self.core.set_write(suite.crypter(&sats));

        self.client_finish = Some(Box::new(ClientFinishKeys {
            handshake_secret: chts.clone(),
            application_secret: cats,
            server_application_secret: sats,
        }));
        #[cfg(test)]
        {
            self.server_hs_secret = Some(shts.clone());
        }
        // mTLS: expect Certificate next instead of Finished.
        self.state = if self.config.common.client_auth.is_some() {
            State::WaitClientCertificate
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    /// Resumes a server flight suspended for an external `CertificateVerify`
    /// signature: emits the CertificateVerify with the caller-supplied
    /// `signature`, then finishes the flight. Returns the signature input +
    /// negotiated scheme via [`Self::pending_signature`].
    ///
    /// Only valid while the engine is actually parked in
    /// [`State::AwaitingCertVerifySignature`] and has not queued its own
    /// `close_notify`: anything else - including a connection that failed
    /// or received a fatal alert while the signature was being computed -
    /// is `InappropriateState`. `pending_flight` is dropped on those paths
    /// too ([`Self::close`]), but the state is what is checked so the flight
    /// can never be replayed into a dead connection.
    pub(crate) fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        if self.state != State::AwaitingCertVerifySignature || self.core.sent_close_notify() {
            return Err(Error::InappropriateState);
        }
        let mut pf = self
            .pending_flight
            .take()
            .ok_or(Error::InappropriateState)?;
        let identity = &self.config.identity;
        identity.check_own_signature(pf.scheme, &pf.content, signature)?;
        self.emit_certificate_verify(pf.scheme, signature);
        self.finish_server_flight(&pf.shts, &pf.chts, &mut pf.ks, pf.ch_random)
    }

    /// If the flight is suspended awaiting an external signature, returns the
    /// IANA scheme code point and the bytes to sign.
    pub(crate) fn pending_signature(&self) -> Option<(SignatureScheme, Vec<u8>)> {
        self.pending_flight
            .as_ref()
            .map(|pf| (pf.scheme, pf.content.clone()))
    }

    fn send_encrypted_extensions(&mut self) {
        let mut extensions = Vec::new();
        if let Some(p) = &self.alpn_negotiated {
            extensions.push(ext::alpn_protocols(&[p.as_slice()]));
        }
        if let Some(limit) = self.core.record_size_limits().1 {
            extensions.push(ext::record_size_limit(limit.bytes()));
        }
        self.core
            .emit_handshake(&EncryptedExtensions(extensions).encode());
    }

    fn send_certificate(&mut self) {
        let msg = CertificateList::encode(
            self.config.identity.chain(),
            CertificateFormat::Tls13Server,
            |i| {
                let mut extensions = Vec::new();
                // Only the leaf carries staples and only when requested.
                if i == 0
                    && self.peer_offered_ocsp_staple
                    && let Some(ocsp) = &self.config.common.stapled_ocsp_response
                {
                    extensions.push((
                        ExtensionType::STATUS_REQUEST,
                        ext::certificate_status_ocsp(ocsp),
                    ));
                }
                if i == 0
                    && self.peer_requested_crl
                    && let Some(crl) = &self.config.stapled_crl
                {
                    extensions.push((ExtensionType::STAPLED_CRL, crl.clone()));
                }
                #[cfg(test)]
                if let Some(Some(ocsp)) = self.config.chain_ocsp_responses.get(i) {
                    extensions.push((
                        ExtensionType::STATUS_REQUEST,
                        ext::certificate_status_ocsp(ocsp),
                    ));
                }
                extensions
            },
        );
        self.core.emit_handshake(&msg);
    }

    /// RFC 8446 §4.3.2: emit a `CertificateRequest` with the signature
    /// algorithms we accept. `certificate_request_context` is empty for
    /// handshake (non-post-handshake) authentication.
    fn send_certificate_request(&mut self) {
        let request = &self.config.request;
        let mut extensions = alloc::vec![ext::signature_algorithms_list(&request.schemes)];
        extensions.extend(ext::certificate_schemes(&request.certificate_schemes));
        let msg = crate::tls::codec::encode_certificate_request(&extensions);
        self.core.emit_handshake(&msg);
    }

    fn send_finished(&mut self, suite: SuiteParams, shts: &Secret) -> Result<(), Error> {
        let th = self.core.transcript.current_hash()?;
        let verify_data = finished_verify_data(suite.hash, shts, th.as_slice());
        let msg = Finished(verify_data.as_slice()).encode();
        self.core.emit_handshake(&msg);
        Ok(())
    }

    /// mTLS: process the client's `Certificate` message. Empty chain is
    /// allowed only when policy is `required = false`.
    fn on_client_certificate(
        &mut self,
        msg_type: u8,
        body: &[u8],
        raw: &[u8],
    ) -> Result<(), Error> {
        // Nor a `CompressedCertificate` (RFC 8879): we never ask for one.
        if msg_type != hs_type::CERTIFICATE {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::Certificate).into());
        }
        let chain = super::peer::certificate_list(
            body,
            CertificateFormat::Tls13Client,
            straumr_diagnostics::TlsRole::Server,
        )?
        .into_chain();
        self.core.transcript.update(raw);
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
            // Allowed: skip CertificateVerify, head straight to client Finished.
            self.client_cert_chain = None;
            self.client_leaf_key = None;
            self.state = State::WaitClientFinished;
            return Ok(());
        };
        // Validate the chain against the configured roots, applying the
        // server's signature-algorithm whitelist to every chain signature and
        // enforcing the client cert's validity period at the one verification
        // time. mTLS: leaf is a client cert, so require `id-kp-clientAuth` EKU.
        let leaf_key = super::peer::judge_client(&self.config.common, &policy.roots, &chain)?;
        self.client_cert_chain = Some(chain);
        self.client_leaf_key = Some(leaf_key);
        self.state = State::WaitClientCertVerify;
        Ok(())
    }

    /// mTLS: process the client's `CertificateVerify` message and verify the
    /// signature against the leaf key recovered in `on_client_certificate`.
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

        // RFC 8446 §4.4.3: rsa_pkcs1_* schemes MUST NOT appear in TLS 1.3
        // CertificateVerify (legacy chain signatures only).
        if scheme.is_rsa_pkcs1() {
            return Err(Fault::Pkcs1Signature.into());
        }
        // RFC 8446 §4.4.3: "If the CertificateVerify message is sent by a
        // client, the signature algorithm MUST be one offered in the server's
        // CertificateRequest message". A scheme outside that list is a protocol
        // violation even if the signature registry could verify it.
        if !self.config.request.schemes.contains(&scheme) {
            return Err(Fault::UnofferedScheme(Message::CertificateVerify).into());
        }

        // The transcript at this point includes everything up to (and not
        // including) this CertificateVerify, which is exactly the input the
        // client signed.
        let th = self.core.transcript.current_hash()?;
        let content = certificate_verify_content(false, th.as_slice());
        let leaf_key = self
            .client_leaf_key
            .as_ref()
            .ok_or(Error::InappropriateState)?;
        crate::tls::crypto::verify_signature(
            ProtocolVersion::TLSv1_3,
            Message::CertificateVerify,
            scheme,
            leaf_key,
            &content,
            signature,
            &self.config.common.signature_policy,
        )?;
        self.peer_signature_scheme = Some(scheme);

        self.core.transcript.update(raw);
        self.state = State::WaitClientFinished;
        Ok(())
    }

    fn on_client_finished(&mut self, msg_type: u8, body: &[u8], raw: &[u8]) -> Result<(), Error> {
        if msg_type != hs_type::FINISHED {
            return Err(Fault::OutOfTurn(Message::of(msg_type), Due::Finished).into());
        }
        // Taken, not borrowed: nothing after this message needs them, and a
        // failure here ends the connection.
        let keys = self.client_finish.take().ok_or(Error::InappropriateState)?;
        let suite = self.suite.ok_or(Error::InappropriateState)?;

        // RFC 8446 §4.4.4: an incorrect Finished MUST terminate the
        // connection with `decrypt_error`.
        let th = self.core.transcript.current_hash()?;
        crate::tls::crypto::verify_finished(
            suite.hash,
            &keys.handshake_secret,
            th.as_slice(),
            body,
        )?;
        self.core.transcript.update(raw);

        // Carry the handshake's negotiated inbound limit across the key change.
        let inbound_limit = self.core.record_size_limits().1;
        let read = suite.crypter(&keys.application_secret);
        self.core.install_application(
            read,
            inbound_limit,
            TrafficSecrets::new(
                suite,
                keys.application_secret.clone(),
                keys.server_application_secret.clone(),
            ),
        )?;
        // No further transcript hash is needed, so stop buffering handshake
        // bytes: post-handshake `KeyUpdate` traffic must not grow the heap for
        // the life of the connection.
        self.core.transcript.seal();
        self.state = State::Connected;
        Ok(())
    }

    /// Test hook: the server handshake traffic secret, for KAT comparison.
    #[cfg(test)]
    pub(crate) fn server_hs_secret_bytes(&self) -> Vec<u8> {
        self.server_hs_secret
            .as_ref()
            .map(|s| s.as_slice().to_vec())
            .unwrap_or_default()
    }
}

impl<R: RngCore + straumr_crypto::rng::CryptoRng> Engine13 for ServerConnection<R> {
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
        ServerConnection::close(self, reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::rsa_test_key_a;
    use crate::tls::ContentType;
    use crate::tls::codec::read_record;
    use crate::tls::refusal::expect::{Fault, *};
    use crate::tls::{FormRule, KeyShareRule, ProtocolFault, RecordRule};
    use crate::x509::{Certificate, DistinguishedName, Time, Validity};
    use straumr_crypto::hash::Sha256;
    use straumr_crypto::rsa::BoxedRsaPrivateKey;
    use straumr_test_support::from_hex_vec;

    /// That the hello has no such extension.
    fn missing(ty: ExtensionType) -> Error {
        ProtocolFault::Extension(Message::ClientHello, ty, ExtensionRule::Missing).into()
    }

    /// An RNG that returns a fixed script of bytes, then zeros - to reproduce
    /// the RFC 8448 server random and ephemeral key exactly.
    struct ScriptedRng {
        data: Vec<u8>,
        pos: usize,
    }
    impl straumr_crypto::rng::CryptoRng for ScriptedRng {}
    impl RngCore for ScriptedRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), straumr_crypto::rng::RngError> {
            for b in dest.iter_mut() {
                *b = self.data.get(self.pos).copied().unwrap_or(0);
                self.pos += 1;
            }
            Ok(())
        }
    }

    fn test_server_config() -> ServerConfig {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("straumr test server");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        ServerConfig::with_rsa(alloc::vec![cert.to_der().to_vec()], boxed)
    }

    // RFC 8448 §3: feed the exact ClientHello and seed the server's random and
    // ephemeral key; the emitted ServerHello and derived server handshake
    // traffic secret must match the trace byte-for-byte.
    #[test]
    fn rfc8448_server_hello_byte_exact() {
        let client_hello = from_hex_vec(include_str!("../../../testdata/rfc8448_client_hello.hex"));
        let expected_sh = from_hex_vec(include_str!("../../../testdata/rfc8448_server_hello.hex"));

        // Script: server random (from the trace ServerHello) || server x25519
        // private key (from the trace).
        let server_random =
            from_hex_vec("a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928");
        let server_priv =
            from_hex_vec("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e");
        let mut script = server_random;
        script.extend_from_slice(&server_priv);
        let rng = ScriptedRng {
            data: script,
            pos: 0,
        };

        // The trace negotiates AES-128-GCM, whatever this CPU would prefer, and
        // X25519, though its client supports P-384 as well.
        let mut config = test_server_config().with_groups(alloc::vec![NamedGroup::X25519]);
        config.cipher_suites =
            alloc::vec![crate::tls::SupportedCipherSuite::Aes128GcmSha256.params()];
        let mut server = ServerConnection::new(config, rng);

        // Frame the ClientHello as a plaintext handshake record and feed it.
        let mut record = alloc::vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&u16::try_from(client_hello.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&client_hello);
        server.read_tls(&record);
        server.process_new_packets().unwrap();

        // The first emitted record is the plaintext ServerHello.
        let out = server.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.content_type, ContentType::Handshake);
        assert_eq!(rec.fragment, &expected_sh[..]);

        // And the derived server handshake traffic secret matches the trace.
        assert_eq!(
            server.server_hs_secret_bytes(),
            from_hex_vec("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
        );
    }

    /// A server flight suspended for an external `CertificateVerify`
    /// signature must not outlive the connection: once a fatal error has
    /// parked the engine in `Closed`, `provide_signature` is refused instead
    /// of emitting CertificateVerify + Finished and reviving the handshake.
    #[test]
    fn provide_signature_cannot_revive_a_closed_connection() {
        let client_hello = from_hex_vec(include_str!("../../../testdata/rfc8448_client_hello.hex"));
        let chain = test_server_config().identity.chain().to_vec();
        // rsa_pss_rsae_sha256, which the RFC 8448 ClientHello offers.
        let cfg =
            ServerConfig::with_external(chain, alloc::vec![SignatureScheme::RSA_PSS_RSAE_SHA256])
                .with_groups(alloc::vec![NamedGroup::X25519]);
        let mut server = ServerConnection::new(
            cfg,
            ScriptedRng {
                data: alloc::vec![0u8; 64],
                pos: 0,
            },
        );

        let mut record = alloc::vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&u16::try_from(client_hello.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&client_hello);
        server.read_tls(&record);
        server.process_new_packets().unwrap();
        assert!(server.state == State::AwaitingCertVerifySignature);
        assert!(server.pending_signature().is_some());
        let _ = server.write_tls();

        // No message may come now, by the state alone. In plaintext the record is refused before.
        assert_eq!(
            server.dispatch_handshake(&[hs_type::FINISHED, 0, 0, 0]),
            Err(ProtocolFault::BeforeServerFinished(Message::Finished).into())
        );

        // A stray plaintext handshake message while suspended is fatal and
        // closes the connection, taking the parked flight with it.
        server.read_tls(&[0x16, 0x03, 0x03, 0, 4, hs_type::FINISHED, 0, 0, 0]);
        assert_eq!(
            server.process_new_packets(),
            Err(RecordRule::PlaintextHandshake.into())
        );
        assert!(matches!(
            server.state,
            State::Closed(Closed {
                reason: CloseReason::Failed,
                completed: false
            })
        ));
        assert!(server.pending_signature().is_none());
        let _ = server.write_tls();

        // The late signature is refused and emits nothing.
        assert!(matches!(
            server.provide_signature(&[0u8; 256]),
            Err(Error::InappropriateState)
        ));
        assert!(matches!(
            server.state,
            State::Closed(Closed {
                reason: CloseReason::Failed,
                completed: false
            })
        ));
        assert!(!server.wants_write());
    }

    /// RFC 8446 §5: "If an implementation detects a change_cipher_spec
    /// record received before the first ClientHello message ... it MUST be
    /// treated as an unexpected record type." The server used to drop it as
    /// middlebox noise.
    #[test]
    fn ccs_before_the_first_client_hello_is_unexpected() {
        let rng = ScriptedRng {
            data: Vec::new(),
            pos: 0,
        };
        let mut server = ServerConnection::new(test_server_config(), rng);
        server.read_tls(&[20, 0x03, 0x03, 0, 1, 1]);
        assert_eq!(
            server.process_new_packets(),
            Err(RecordRule::ChangeCipherSpecTurn.into())
        );
    }

    // RFC 8446 §4.2.11: pre_shared_key MUST be the last extension in the
    // ClientHello.
    #[test]
    fn server_rejects_psk_not_last_in_clienthello() {
        use crate::tls::codec::{CipherSuite, ClientHello, ExtensionType};

        let rng = ScriptedRng {
            data: alloc::vec![0u8; 256],
            pos: 0,
        };
        let mut server = ServerConnection::new(test_server_config(), rng);

        // A CH whose extension list is `[PRE_SHARED_KEY, KEY_SHARE]` - PSK
        // is NOT the last extension. The placement check fires before its body
        // is read.
        let psk_body: alloc::vec::Vec<u8> = alloc::vec![0u8; 4];
        let ks_body: alloc::vec::Vec<u8> = alloc::vec![0u8; 2];
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [0x11; 32],
            session_id: alloc::vec::Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions: alloc::vec![
                (ExtensionType::PRE_SHARED_KEY, psk_body),
                (ExtensionType::KEY_SHARE, ks_body),
            ],
        };
        let raw = ch.encode();
        // raw = msg_type(1) || length(3) || body. Body is raw[4..].
        let body = &raw[4..];
        let err = server
            .on_client_hello(hs_type::CLIENT_HELLO, body, &raw)
            .unwrap_err();
        assert_eq!(err, ProtocolFault::PskOrder.into());
    }

    /// Feeds a forged TLS 1.3 ClientHello carrying exactly `extensions` to a
    /// fresh server and returns the handshake error (if any).
    fn forged_ch_result(
        extensions: alloc::vec::Vec<(crate::tls::codec::ExtensionType, alloc::vec::Vec<u8>)>,
    ) -> Result<(), Error> {
        use crate::tls::codec::{CipherSuite, ClientHello};
        let rng = ScriptedRng {
            data: alloc::vec![0u8; 256],
            pos: 0,
        };
        let mut server = ServerConnection::new(test_server_config(), rng);
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [0x22; 32],
            session_id: alloc::vec::Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions,
        };
        let raw = ch.encode();
        server.on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw)
    }

    #[test]
    fn hello_form_checks_keep_their_alert_precedence() {
        let malformed_versions = (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 3, 4, 0]);
        let bad_psk = (ExtensionType::PRE_SHARED_KEY, Vec::new());
        // A misplaced PSK is refused before errors in its lists or the versions.
        assert_eq!(
            forged_ch_result(alloc::vec![bad_psk, malformed_versions.clone()]),
            Err(ProtocolFault::PskOrder.into())
        );
        // Version decoding comes before checking for a missing key share.
        assert_eq!(
            forged_ch_result(alloc::vec![malformed_versions]),
            Err(Message::ClientHello
                .extension(ExtensionType::SUPPORTED_VERSIONS)
                .breaks(FormRule::CutEntry))
        );
        // The pair is mandatory before either member's body is interpreted.
        assert_eq!(
            forged_ch_result(alloc::vec![
                ext::client_supported_versions(),
                (ExtensionType::KEY_SHARE, Vec::new())
            ]),
            Err(missing(ExtensionType::SUPPORTED_GROUPS))
        );
    }

    /// The extension set of a well-formed TLS 1.3 ClientHello: every
    /// mandatory extension (RFC 8446 §9.2) plus `psk_key_exchange_modes`.
    /// The §9.2 tests below drop one entry at a time.
    fn well_formed_ch_extensions()
    -> alloc::vec::Vec<(crate::tls::codec::ExtensionType, alloc::vec::Vec<u8>)> {
        alloc::vec![
            ext::client_supported_versions(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::signature_algorithms(),
            ext::psk_key_exchange_modes(&[1]),
            ext::client_key_shares(&[(NamedGroup::X25519, alloc::vec![0x42u8; 32])]),
        ]
    }

    /// The baseline forged CH is accepted, so the negative tests below prove something.
    #[test]
    fn well_formed_forged_ch_passes_mandatory_extension_checks() {
        assert_eq!(forged_ch_result(well_formed_ch_extensions()), Ok(()));
    }

    /// RFC 8446 §9.2: a TLS 1.3 ClientHello without `key_share` (and not
    /// offering PSK-only key exchange) MUST be refused with
    /// `missing_extension`.
    #[test]
    fn server_missing_extension_when_key_share_absent() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| {
                *t != ExtensionType::KEY_SHARE && *t != ExtensionType::SUPPORTED_GROUPS
            })
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert_eq!(err, ProtocolFault::NoKeyExchange.into());
        assert_eq!(err.alert().as_u8(), 109);
    }

    /// RFC 8446 §9.2: `supported_groups` without `key_share` is
    /// `missing_extension`.
    #[test]
    fn server_missing_extension_when_key_share_absent_but_groups_present() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::KEY_SHARE)
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert_eq!(err, missing(ExtensionType::KEY_SHARE));
        assert_eq!(err.alert().as_u8(), 109);
    }

    /// RFC 8446 §9.2: `key_share` without `supported_groups` is
    /// `missing_extension`.
    #[test]
    fn server_missing_extension_when_supported_groups_absent() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::SUPPORTED_GROUPS)
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert_eq!(err, missing(ExtensionType::SUPPORTED_GROUPS));
        assert_eq!(err.alert().as_u8(), 109);
    }

    /// Feeds a forged TLS 1.3 ClientHello advertising `groups` and sharing
    /// `shares` to a default-config server and returns the server with the
    /// handshake result.
    fn default_server_after_ch(
        groups: &[NamedGroup],
        shares: &[(NamedGroup, Vec<u8>)],
    ) -> (
        ServerConnection<straumr_crypto::rng::HmacDrbg<Sha256>>,
        Result<(), Error>,
    ) {
        let rng = crate::test_util::drbg(b"default-server", b"nonce");
        let mut server = ServerConnection::new(test_server_config(), rng);
        let raw = forged_hello(groups, shares).encode();
        let res = server.on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw);
        (server, res)
    }

    fn forged_hello(groups: &[NamedGroup], shares: &[(NamedGroup, Vec<u8>)]) -> ClientHello {
        ClientHello {
            legacy_version: 0x0303,
            random: [0x22; 32],
            session_id: alloc::vec::Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(groups),
                ext::signature_algorithms(),
                ext::client_key_shares(shares),
            ],
        }
    }

    /// RFC 8446 §4.1.1 / §4.2.8: with no group list configured, a client
    /// that advertises an implemented group but sends no share for it (here
    /// an empty `key_share`) MUST get a HelloRetryRequest, not
    /// `handshake_failure`.
    #[test]
    fn default_server_retries_on_empty_key_share() {
        let (server, res) = default_server_after_ch(&[NamedGroup::SECP384R1], &[]);
        res.expect("an empty key_share must trigger a HelloRetryRequest");
        assert!(server.state == State::WaitClientHelloRetry);
        assert!(matches!(
            server.hrr,
            Some(Retry::Requested {
                group: NamedGroup::SECP384R1,
                ..
            })
        ));
    }

    #[test]
    fn shares_are_an_ordered_subset_of_supported_groups() {
        let groups = [NamedGroup::X25519, NamedGroup::SECP256R1];
        let share = (groups[0], alloc::vec![42;32]);
        let p256 = (groups[1], alloc::vec![4;65]);
        for (list, fault) in [
            (
                [share.clone(), share.clone()],
                ProtocolFault::DuplicateShare,
            ),
            ([p256, share.clone()], ProtocolFault::ShareOrder),
        ] {
            assert_eq!(default_server_after_ch(&groups, &list).1, Err(fault.into()));
        }
        assert_eq!(
            default_server_after_ch(&groups[1..], &[share]).1,
            Err(ProtocolFault::ShareOrder.into())
        );
    }

    /// A share for `group` that is a valid public key. The hybrid's ML-KEM half is
    /// one of a client's own.
    fn valid_share(group: NamedGroup) -> (NamedGroup, Vec<u8>) {
        let mut rng = crate::test_util::drbg(b"valid-share", b"nonce");
        let mut point = |curve| {
            BoxedEcdhPrivateKey::try_generate(curve, &mut rng)
                .unwrap()
                .public_key()
                .to_sec1()
        };
        let share = match group {
            NamedGroup::SECP256R1 => point(CurveId::P256),
            NamedGroup::SECP384R1 => point(CurveId::P384),
            NamedGroup::X25519 => X25519PrivateKey::try_generate(&mut rng)
                .unwrap()
                .public_key()
                .as_bytes()
                .to_vec(),
            _ => {
                let (_, key) =
                    straumr_crypto::mlkem::MlKem768DecapsKey::from_seeds(&[1; 32], &[2; 32]);
                let mut share = key.to_bytes().to_vec();
                share.extend_from_slice(&valid_share(NamedGroup::X25519).1);
                share
            }
        };
        (group, share)
    }

    /// The server takes its best group of those the client supports, whatever the
    /// client prefers, and asks for a share rather than take a worse one it has.
    #[test]
    fn the_best_common_group_wins_shared_or_not() {
        use NamedGroup as G;
        const HYBRID: G = G::X25519MLKEM768;
        const GREASE: G = NamedGroup(0x0a0a);
        for (supported, shared, expected, retry) in [
            // The best one is shared, and last on the client's list.
            (
                &[G::X25519, G::SECP384R1, HYBRID][..],
                &[G::X25519, G::SECP384R1, HYBRID][..],
                HYBRID,
                false,
            ),
            (
                &[G::X25519, G::SECP384R1],
                &[G::X25519, G::SECP384R1],
                G::SECP384R1,
                false,
            ),
            (&[GREASE, G::X25519], &[G::X25519], G::X25519, false),
            // The best one is not shared, and others are.
            (&[HYBRID, G::X25519], &[G::X25519], HYBRID, true),
            (
                &[HYBRID, G::SECP384R1, G::X25519],
                &[G::SECP384R1, G::X25519],
                HYBRID,
                true,
            ),
            (
                &[G::X25519, G::SECP256R1, G::SECP384R1],
                &[G::X25519],
                G::SECP384R1,
                true,
            ),
            // A share for a group that this server does not use.
            (&[G::SECP256R1, G::X25519], &[G::SECP256R1], G::X25519, true),
            (&[G::X25519], &[], G::X25519, true),
        ] {
            let shares: Vec<_> = shared.iter().map(|&g| valid_share(g)).collect();
            let (server, result) = default_server_after_ch(supported, &shares);
            let context = alloc::format!("{supported:?} {shared:?}");
            assert_eq!(result, Ok(()), "{context}");
            if retry {
                assert!(server.state == State::WaitClientHelloRetry, "{context}");
                assert!(
                    matches!(server.hrr, Some(Retry::Requested { group, .. }) if group == expected),
                    "{context}"
                );
                assert_eq!(server.negotiated_group, None, "{context}");
            } else {
                assert!(server.hrr.is_none(), "{context}");
                assert_eq!(server.negotiated_group, Some(expected), "{context}");
            }
        }
    }

    /// The second hello has exactly one share, for the group that was asked for,
    /// and is otherwise the first one, with every extension in its place.
    #[test]
    fn the_second_hello_answers_what_was_asked() {
        const X: NamedGroup = NamedGroup::X25519;
        const P: NamedGroup = NamedGroup::SECP384R1;
        let answer = |change: &dyn Fn(&mut ClientHello), shares: &[NamedGroup]| {
            let (mut server, first) = default_server_after_ch(&[X, P], &[valid_share(X)]);
            assert_eq!(first, Ok(()));
            assert!(server.state == State::WaitClientHelloRetry);
            let shares: Vec<_> = shares.iter().map(|&g| valid_share(g)).collect();
            let mut hello = forged_hello(&[X, P], &shares);
            change(&mut hello);
            let raw = hello.encode();
            let result = server.on_client_hello_retry(hs_type::CLIENT_HELLO, &raw[4..], &raw);
            result.map(|()| server.negotiated_group)
        };
        let same = |_: &mut ClientHello| ();
        assert_eq!(answer(&same, &[P]), Ok(Some(P)));
        for (shares, fault) in [
            (&[X][..], ProtocolFault::RetryShareGroup),
            // Neither has a share for another group alone, so it is the number that is told.
            (&[X, P], ProtocolFault::RetryShareCount),
            (&[], ProtocolFault::RetryShareCount),
        ] {
            assert_eq!(answer(&same, shares), Err(fault.into()));
        }
        let moved = |hello: &mut ClientHello| hello.extensions.rotate_right(1);
        let changed = ProtocolFault::RetryChanged(Field::Extensions);
        assert_eq!(answer(&moved, &[P]), Err(changed.into()));
        let removed = |hello: &mut ClientHello| {
            hello
                .extensions
                .retain(|(ty, _)| *ty != ExtensionType::KEY_SHARE);
        };
        assert_eq!(
            answer(&removed, &[P]),
            Err(missing(ExtensionType::KEY_SHARE))
        );
    }

    /// RFC 8446 §4.1.4. A retry needs both the outstanding request and
    /// the original suite. Only an internal state error can lose either.
    #[test]
    fn hello_retry_needs_the_saved_request_and_suite() {
        use crate::tls::codec::write_record;
        let x = NamedGroup::X25519;
        let mut record = Vec::new();
        write_record(
            &mut record,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &forged_hello(&[x], &[valid_share(x)]).encode(),
        )
        .unwrap();
        for lose_request in [true, false] {
            let (mut server, result) = default_server_after_ch(&[x], &[]);
            result.unwrap();
            assert!(server.state == State::WaitClientHelloRetry);
            server.write_tls();
            if lose_request {
                server.hrr = None;
            } else {
                server.suite = None;
            }
            server.read_tls(&record);
            let fault = if lose_request {
                crate::tls::InternalFault::MissingRetry
            } else {
                crate::tls::InternalFault::MissingRetrySuite
            };
            assert_eq!(server.process_new_packets(), Err(Error::Internal(fault)));
            assert_eq!(server.write_tls(), [21, 3, 3, 0, 2, 2, 40]);
        }
    }

    /// RFC 8446 §4.1.4. The dispatcher never asks twice. Exercise
    /// the emission guard directly, before any alert can be queued.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "second HelloRetryRequest attempted")
    )]
    fn hello_retry_cannot_be_emitted_twice() {
        let x = NamedGroup::X25519;
        let (mut server, result) = default_server_after_ch(&[x], &[]);
        result.unwrap();
        let suite = server.suite.unwrap();
        let err = server
            .emit_hello_retry_request(forged_hello(&[x], &[]), Vec::new(), suite, x)
            .unwrap_err();
        assert_eq!(err, Error::Internal(crate::tls::InternalFault::SecondRetry));
        assert_eq!(err.alert().as_u8(), 40);
    }

    /// A bad share for the best group is the client's fault. It is not asked for
    /// again, and no other group takes its place.
    #[test]
    fn a_bad_share_for_the_best_group_ends_the_handshake() {
        let mut bad = valid_share(NamedGroup::SECP384R1);
        bad.1[40] ^= 1;
        let (server, result) = default_server_after_ch(
            &[NamedGroup::SECP384R1, NamedGroup::X25519],
            &[bad, valid_share(NamedGroup::X25519)],
        );
        let point = ProtocolFault::KeyShare(Message::ClientHello, KeyShareRule::Point);
        assert_eq!(result, Err(point.into()));
        assert!(server.hrr.is_none());
    }

    /// A client without a group of ours cannot be served (`handshake_failure`,
    /// RFC 8446 §4.1.1), with or without a retry. By default that includes one
    /// that has only P-256.
    #[test]
    fn default_server_refuses_clients_without_a_common_group() {
        let p256 = [valid_share(NamedGroup::SECP256R1)];
        for (group, shares) in [
            (NamedGroup(0x0a0a), &[][..]),
            (NamedGroup::SECP256R1, &[]),
            (NamedGroup::SECP256R1, &p256),
        ] {
            let (server, res) = default_server_after_ch(&[group], shares);
            assert_eq!(res, Err(Error::NothingInCommon(Negotiated::Group)));
            assert!(server.hrr.is_none());
        }
    }

    /// RFC 8446 §4.2.3 / §9.2: certificate authentication without
    /// `signature_algorithms` is `missing_extension`.
    #[test]
    fn server_missing_extension_when_signature_algorithms_absent() {
        let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::SIGNATURE_ALGORITHMS)
            .collect();
        let err = forged_ch_result(exts).unwrap_err();
        assert_eq!(err, missing(ExtensionType::SIGNATURE_ALGORITHMS));
        assert_eq!(err.alert().as_u8(), 109);
    }

    /// RFC 8446 §4.2.9: `pre_shared_key` without `psk_key_exchange_modes`
    /// MUST abort with `missing_extension`.
    #[test]
    fn server_missing_extension_when_psk_offered_without_modes() {
        let mut exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| *t != ExtensionType::PSK_KEY_EXCHANGE_MODES)
            .collect();
        exts.push(ext::client_pre_shared_key(&[(&[0x77; 16], 32)]));
        let err = forged_ch_result(exts).unwrap_err();
        assert_eq!(err, missing(ExtensionType::PSK_KEY_EXCHANGE_MODES));
        assert_eq!(err.alert().as_u8(), 109);
    }

    /// RFC 8446 §4.2.9: a client that only offers `psk_ke` may legally omit
    /// `key_share` - that shape is well-formed, so the refusal (no PSK is ever
    /// accepted) is `handshake_failure`, not `missing_extension`. Nor does it
    /// need `signature_algorithms`, which only a certificate calls for.
    #[test]
    fn server_psk_ke_only_without_key_share_is_not_missing_extension() {
        let mut exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
            .into_iter()
            .filter(|(t, _)| {
                *t != ExtensionType::KEY_SHARE
                    && *t != ExtensionType::SUPPORTED_GROUPS
                    && *t != ExtensionType::PSK_KEY_EXCHANGE_MODES
            })
            .collect();
        exts.push(ext::psk_key_exchange_modes(&[0]));
        exts.push(ext::client_pre_shared_key(&[(&[0x77; 16], 32)]));
        let bare = exts
            .iter()
            .filter(|(t, _)| *t != ExtensionType::SIGNATURE_ALGORITHMS)
            .cloned()
            .collect();
        for exts in [exts, bare] {
            let expected = Err(Error::NothingInCommon(Negotiated::PskOnly));
            assert_eq!(forged_ch_result(exts), expected);
        }
    }

    /// An offered PSK is checked and passed over: the certificate handshake
    /// runs, and needs what one needs.
    #[test]
    fn an_offered_psk_is_checked_and_passed_over() {
        let outcome = |psk: Vec<u8>, drop: Option<ExtensionType>, retry: bool| {
            let mut crng = crate::test_util::drbg(b"psk-c", b"n");
            let share = X25519PrivateKey::try_generate(&mut crng)
                .unwrap()
                .public_key();
            let shares = if retry {
                Vec::new()
            } else {
                alloc::vec![(NamedGroup::X25519, share.as_bytes().to_vec())]
            };
            let mut extensions = alloc::vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::signature_algorithms(),
                ext::psk_key_exchange_modes(&[99, 1]),
                ext::client_key_shares(&shares),
                (ExtensionType::PRE_SHARED_KEY, psk),
            ];
            extensions.retain(|(ty, _)| Some(*ty) != drop);
            let raw = ClientHello {
                legacy_version: 0x0303,
                random: [0x22; 32],
                session_id: Vec::new(),
                cipher_suites: alloc::vec![crate::tls::codec::CipherSuite::AES_128_GCM_SHA256],
                extensions,
            }
            .encode();
            let mut server = ServerConnection::new(test_server_config(), crng);
            server
                .on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw)
                .map(|()| {
                    (
                        server.state == State::WaitClientFinished,
                        server.hrr.is_some(),
                    )
                })
        };
        // Also with a binder no hash of ours has.
        let good = ext::client_pre_shared_key(&[(b"ticket", 32), (b"other", 64)]).1;
        assert_eq!(outcome(good.clone(), None, false), Ok((true, false)));
        assert_eq!(outcome(good.clone(), None, true), Ok((false, true)));
        assert_eq!(
            outcome(good, Some(ExtensionType::SIGNATURE_ALGORITHMS), false),
            Err(missing(ExtensionType::SIGNATURE_ALGORITHMS))
        );
        // What a client marks as early data has an empty body and a PSK.
        let early_data = Message::ClientHello.extension(ExtensionType::EARLY_DATA);
        for (early, psk, expected) in [
            (&[][..], true, Ok(())),
            (&[0], true, Err(early_data.breaks(FormRule::NotEmpty))),
            (&[], false, Err(ProtocolFault::EarlyDataWithoutPsk.into())),
        ] {
            let mut extensions = well_formed_ch_extensions();
            extensions.push((ExtensionType::EARLY_DATA, early.to_vec()));
            if psk {
                extensions.push(ext::client_pre_shared_key(&[(b"ticket", 32)]));
            }
            assert_eq!(forged_ch_result(extensions), expected, "{early:?} {psk}");
        }
        let short = ext::client_pre_shared_key(&[(b"ticket", 31)]).1;
        for retry in [false, true] {
            let binder = Message::ClientHello.field(Field::PskBinder);
            assert_eq!(
                outcome(short.clone(), None, retry),
                Err(binder.breaks(FormRule::TooShort))
            );
        }
    }

    /// Builds a TLS 1.3 `Certificate` handshake message (header + body) from a
    /// single-cert chain, returning `(body, raw)`. Empty
    /// `certificate_request_context` and empty per-cert extensions.
    fn encode_client_certificate_13(cert_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut entries = Vec::new();
        let len = cert_der.len();
        entries.extend_from_slice(&[
            len.to_le_bytes()[2],
            len.to_le_bytes()[1],
            len.to_le_bytes()[0],
        ]);
        entries.extend_from_slice(cert_der);
        entries.extend_from_slice(&[0u8, 0u8]); // u16 extensions length = 0

        let mut body = Vec::new();
        body.push(0u8); // certificate_request_context length = 0
        let outer = entries.len();
        body.extend_from_slice(&[
            outer.to_le_bytes()[2],
            outer.to_le_bytes()[1],
            outer.to_le_bytes()[0],
        ]);
        body.extend_from_slice(&entries);

        let mut raw = alloc::vec![hs_type::CERTIFICATE];
        let bl = body.len();
        raw.extend_from_slice(&[
            bl.to_le_bytes()[2],
            bl.to_le_bytes()[1],
            bl.to_le_bytes()[0],
        ]);
        raw.extend_from_slice(&body);
        (body, raw)
    }

    /// The TLS 1.3 mTLS server enforces the client cert's
    /// `notBefore`/`notAfter`. With a pinned verification time, an expired
    /// client cert is rejected. (Self-signed leaf == its own trust anchor.)
    #[test]
    fn tls13_mtls_rejects_expired_client_cert() {
        use crate::tls::pki::RootCertStore;
        use crate::x509::CertSigner;

        let key = crate::test_util::p384_key(b"f1-13-expired");
        let name = DistinguishedName::common_name("expired-client");
        let validity = Validity::new(
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2020, 12, 31, 23, 59, 59),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["expired-client"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();

        let cfg = test_server_config()
            .configure(|opts| {
                opts.client_auth = Some(crate::tls::ClientAuth::new(roots, true).unwrap());
            })
            .configure(|opts| opts.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
        let rng = crate::test_util::drbg(b"f1-13-s", b"nonce");
        let mut s = ServerConnection::new(cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_13(&cert_der);
        assert_eq!(
            why(s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)),
            Fault::at(Reason::Expired, 0)
        );
    }

    /// In TLS 1.3 an in-window client cert is still accepted under
    /// the same enforced verification time.
    #[test]
    fn tls13_mtls_accepts_valid_client_cert() {
        use crate::tls::pki::RootCertStore;
        use crate::x509::CertSigner;

        let key = crate::test_util::p384_key(b"f1-13-valid");
        let name = DistinguishedName::common_name("valid-client");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["valid-client"],
        )
        .unwrap();
        let cert_der = cert.to_der().to_vec();

        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();

        let cfg = test_server_config()
            .configure(|opts| {
                opts.client_auth = Some(crate::tls::ClientAuth::new(roots, true).unwrap());
            })
            .configure(|opts| opts.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
        let rng = crate::test_util::drbg(b"f1-13-s-ok", b"nonce");
        let mut s = ServerConnection::new(cfg, rng);
        s.state = State::WaitClientCertificate;

        let (body, raw) = encode_client_certificate_13(&cert_der);
        s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)
            .expect("in-window client cert should be accepted");
        assert_eq!(s.client_cert_chain.as_ref().unwrap().as_slice().len(), 1);
        assert!(s.client_leaf_key.is_some());
        assert!(s.state == State::WaitClientCertVerify);
    }

    /// RFC 8446 §4.2.8.2: P-256/P-384 key shares must be uncompressed
    /// points. A compressed (`0x02`/`0x03`) share of an otherwise valid
    /// point is `illegal_parameter`, for its length already.
    #[test]
    fn compressed_ec_key_share_is_rejected() {
        for (curve, group) in [
            (CurveId::P256, NamedGroup::SECP256R1),
            (CurveId::P384, NamedGroup::SECP384R1),
        ] {
            let cfg = test_server_config().with_groups(alloc::vec![group]);
            let mut server = ServerConnection::new(cfg, crate::test_util::drbg(b"cmp-s", b"nonce"));
            let mut crng = crate::test_util::drbg(b"cmp-c", b"nonce");
            let full = BoxedEcdhPrivateKey::try_generate(curve, &mut crng)
                .unwrap()
                .public_key()
                .to_sec1();
            let flen = (full.len() - 1) / 2;
            let mut compressed = alloc::vec![0x02 | (full[full.len() - 1] & 1)];
            compressed.extend_from_slice(&full[1..1 + flen]);
            let ch1 = ClientHello {
                legacy_version: 0x0303,
                random: [0x55; 32],
                session_id: Vec::new(),
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions: alloc::vec![
                    ext::client_supported_versions(),
                    ext::supported_groups_list(&[group]),
                    ext::signature_algorithms(),
                    ext::client_key_shares(&[(group, compressed)]),
                ],
            }
            .encode();
            assert_eq!(
                server.on_client_hello(hs_type::CLIENT_HELLO, &ch1[4..], &ch1),
                Err(ProtocolFault::KeyShare(Message::ClientHello, KeyShareRule::Length).into())
            );
        }
    }
}
