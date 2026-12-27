//! Peer authentication for every engine: what makes a peer's certificate
//! chain trusted, and the caller's verifier hook.
//!
//! Who a peer is goes through types that only this module can make. A client keeps the
//! [`ServerCertificates`] unjudged until the message that proves possession of the leaf key,
//! which makes them a [`VerifiedServer`], by one sequence of checks for both versions. A server
//! settles once whom it asks for a certificate ([`Demand`]), and gets a [`ClientIdentity`] from
//! a client that it asked for none, one that may have none, or one that proved what it showed.
//! A handshake cannot be completed without one of the two.

use super::completion::{PeerEvidence, Shown};
use super::engine::Received;
use super::keys12::Hello12;
use crate::signature_registry::{SignaturePolicy, Use};
use crate::tls::codec::handshake12::{ServerKeyExchange, signed_message};
use crate::tls::codec::{
    CertificateFormat, CertificateList, CertificateVerify, NamedGroup, SignatureScheme, hs_type,
};
use crate::tls::config::{ChainStatus, NameCheck};
use crate::tls::crypto::prf::Label;
use crate::tls::crypto::sign::key_fits_ecdhe_ecdsa;
use crate::tls::crypto::{SigKind, Transcript, certificate_verify_content, verify_signature};
use crate::tls::opts::{ClientCommon, ServerCommon};
use crate::tls::pki::search::{ChainPurpose, Verifier};
use crate::tls::pki::{
    CertificateReason, CrlStore, Fault, IssuerPolicy, Judgement, RootCertStore, decode_peer,
};
use crate::tls::{
    CertChain, CertificateMessageLimit, ClientAuth, Due, Error, ExtensionRule, HandshakeField,
    HandshakeMessage, ProtocolFault, ProtocolVersion, VerifierError, VerifierUnavailable,
};
use crate::x509::Time;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;
use straumr_diagnostics::TlsRole;

/// What a chain is checked against.
#[derive(Clone, Copy)]
pub(crate) struct Trust<'a> {
    pub(crate) roots: &'a RootCertStore,
    /// The configured CRLs, without any the peer stapled.
    pub(crate) crls: &'a CrlStore,
    /// The one that whoever judges was given, and never what it has in common with
    /// another. Fewer signatures are not always stricter: a list that revokes would no
    /// longer count if its own were left out.
    pub(crate) policy: &'a SignaturePolicy,
    pub(crate) issuers: &'a IssuerPolicy,
}

/// What a server stapled to its certificates, unjudged.
#[derive(Clone, Copy, Default)]
pub(crate) struct Stapled<'a> {
    /// The OCSP responses, by position in the chain. A certificate past the
    /// end has none.
    pub(crate) ocsp: &'a [Option<Vec<u8>>],
    /// The CRL, which counts beside the configured ones. Only what the peer
    /// sent, as it sent it: every judgement reads it and merges it with its
    /// own, so none can miss that it cannot be read.
    pub(crate) crl: Option<&'a [u8]>,
}

impl<'a> Stapled<'a> {
    /// The OCSP response that came with the certificate at `index`.
    pub(crate) fn ocsp(&self, index: usize) -> Option<&'a [u8]> {
        self.ocsp.get(index)?.as_deref()
    }
}

impl core::fmt::Debug for Stapled<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stapled")
            .field(
                "ocsp",
                &self
                    .ocsp
                    .iter()
                    .map(|response| response.as_ref().map(Vec::len))
                    .collect::<Vec<_>>(),
            )
            .field("crl", &self.crl.map(<[u8]>::len))
            .finish()
    }
}

#[test]
fn stapled_debug_shows_lengths_by_certificate() {
    let responses = [Some(alloc::vec![123, 234]), None, Some(alloc::vec![98])];
    let stapled = Stapled {
        ocsp: &responses,
        crl: Some(&[90, 91, 92]),
    };
    assert_eq!(
        alloc::format!("{stapled:?}"),
        "Stapled { ocsp: [Some(2), None, Some(1)], crl: Some(3) }"
    );
}

/// Validates a server's chain for [`ChainPurpose::Server`] with the OCSP
/// responses stapled to it and matches its leaf against `name` unless `check`
/// exempts it, all at `time`: the one sequence live handshakes and a
/// verifier's own policy share. Returns the leaf key.
///
/// Every response on a certificate of the path has to vouch for it, on an
/// intermediate as on the leaf: both `revoked` and `unknown` are refused, and
/// so is one that cannot be verified. It is checked against the issuer within
/// the validated path, never the certificate sent next. A path a response
/// refuses gives way to another that holds, as with a CRL. Responses on
/// certificates off the path are not judged.
///
/// A stapled CRL must be one [`CrlStore::add_der`] takes, whatever it covers
/// and whether or not the path needs it: what the server offered as evidence is
/// never dropped unread. Once read it counts like a configured one. A refusal
/// is reported last, since any other fault says more about the certificate.
pub(crate) fn verify_server(
    trust: &Trust<'_>,
    chain: &crate::tls::CertChain,
    stapled: Stapled<'_>,
    name: &crate::tls::ReferenceName,
    check: NameCheck,
    time: &Time,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let (merged, unreadable) = match stapled.crl.map(CrlStore::from_staple) {
        None => (None, None),
        Some(Ok(staple)) => (Some(trust.crls.merged_with(&staple)), None),
        Some(Err(refusal)) => (None, Some(refusal)),
    };
    let trust = Trust {
        crls: merged.as_ref().unwrap_or(trust.crls),
        ..*trust
    };
    let path = Verifier::of(&trust, time, ChainPurpose::Server, judgement)
        .with_staples(stapled.ocsp)
        .verify(chain.as_slice())?;
    match check {
        NameCheck::Required => path.verify_hostname(name)?,
        NameCheck::Exempt => {}
    }
    if let Some(refusal) = unreadable {
        return Err(Fault::from(CertificateReason::StapledCrl(refusal)).into());
    }
    Ok(path.leaf_key)
}

/// The certificates that the peer sent, at the side that is `role`. The list alone can be
/// refused, for its length, and that is a judgement like any other. A list that breaks the
/// rules of TLS is none.
///
/// Whatever refuses the list, it is told here and nowhere else.
pub(super) fn certificate_list(
    body: &[u8],
    format: CertificateFormat,
    role: TlsRole,
) -> Result<CertificateList<'_>, Error> {
    refused_unread(role, CertificateList::decode(body, format))
}

/// The chain of a TLS 1.2 server, which has to have one. That version lets the list be empty,
/// so to have sent none is a refusal of the certificate and no fault of the message.
pub(crate) fn server_chain12(body: &[u8]) -> Result<crate::tls::CertChain, Error> {
    let list = certificate_list(body, CertificateFormat::Tls12, TlsRole::Client)?;
    let chain = crate::tls::CertChain::new(list.into_chain());
    let missing = || Fault::from(CertificateReason::Missing).into();
    refused_unread(TlsRole::Client, chain.ok_or_else(missing))
}

/// A judgement that ends before anything is looked at. One that goes on is begun by
/// [`judge_server`] or [`judge_client`], so nothing is numbered here if there is no refusal.
fn refused_unread<T>(role: TlsRole, result: Result<T, Error>) -> Result<T, Error> {
    match result {
        Err(refused @ Error::Certificate(_)) => Judgement::begin().settle(role, Err(refused)),
        other => other,
    }
}

/// What a server identified itself with in a handshake, unjudged, and as it sent it.
pub(crate) struct ServerCertificates {
    pub(super) chain: CertChain,
    /// By position in the chain. A certificate past the end has none.
    pub(super) ocsp: Vec<Option<Vec<u8>>>,
    pub(super) crl: Option<Vec<u8>>,
}

/// The chain of a server for which the configured checks have passed, whatever they are, and
/// which has proved that it holds the key of the leaf.
pub(crate) struct VerifiedServer {
    certificates: ServerCertificates,
    scheme: SignatureScheme,
}

impl VerifiedServer {
    /// Which its signature was made under.
    pub(super) fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(test)]
impl VerifiedServer {
    /// One that has proved nothing.
    pub(super) fn for_test() -> Self {
        let chain = CertChain::new(alloc::vec![alloc::vec![0x30, 0]]).unwrap();
        Self {
            certificates: ServerCertificates {
                chain,
                ocsp: Vec::new(),
                crl: None,
            },
            scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        }
    }
}

impl PeerEvidence for VerifiedServer {
    const FINISHED12: Label = Label::SERVER_FINISHED;

    fn into_shown(self) -> Shown {
        let ServerCertificates { chain, ocsp, crl } = self.certificates;
        // Judged, and nobody can ask for it.
        #[cfg(not(test))]
        drop(crl);
        Shown {
            certificates: Some(chain),
            ocsp,
            #[cfg(test)]
            crl,
        }
    }
}

impl ServerCertificates {
    /// By the `CertificateVerify` of TLS 1.3, which has to be under one of the schemes that our
    /// hello `offered`.
    pub(super) fn prove13(
        self,
        common: &ClientCommon,
        name: Option<&crate::tls::ReferenceName>,
        offered: &[SignatureScheme],
        transcript: &mut Transcript,
        message: Received<'_>,
    ) -> Result<VerifiedServer, Error> {
        let CertificateVerify { scheme, signature } = verify_message13(message, offered)?;
        // The scheme alone decides which keys fit, and the signature
        // check holds the key to it.
        let key = judge_server(common, name, &self, |_| Ok(()))?;
        verify_signature(
            ProtocolVersion::TLSv1_3,
            HandshakeMessage::CertificateVerify,
            scheme,
            &key,
            &certificate_verify_content(true, transcript.current_hash().as_slice()),
            signature,
            &common.signature_policy,
        )?;
        transcript.update(message.raw);
        Ok(VerifiedServer {
            certificates: self,
            scheme,
        })
    }

    /// By the `ServerKeyExchange` of TLS 1.2, whose group and scheme have to be of those that
    /// our hello offered.
    pub(super) fn prove12(
        self,
        common: &ClientCommon,
        name: Option<&crate::tls::ReferenceName>,
        (groups, schemes): (&[NamedGroup], &[SignatureScheme]),
        hello: &Hello12,
        transcript: &mut Transcript,
        message: Received<'_>,
    ) -> Result<(VerifiedServer, ServerKeyExchange), Error> {
        const THIS: HandshakeMessage = HandshakeMessage::ServerKeyExchange;
        message.require(hs_type::SERVER_KEY_EXCHANGE, Due::ServerKeyExchange)?;
        let exchange = ServerKeyExchange::decode(message.body)?;
        if !groups.contains(&exchange.group) {
            return Err(ProtocolFault::UnofferedGroup12.into());
        }
        // RFC 5246 §7.4.3: the signature's (hash, signature) pair "MUST be
        // one of those present in the signature_algorithms extension" of our
        // ClientHello, which may have been one for both versions. A server signing under a
        // scheme it was not offered is choosing our verifier for us:
        // `illegal_parameter`.
        if !schemes.contains(&exchange.scheme) {
            return Err(ProtocolFault::UnofferedScheme(THIS).into());
        }
        let key = judge_server(common, name, &self, |key| {
            // The leaf's key family must match the suite's signature half.
            let kind = hello.suite.sig_kind;
            if !kind.is_some_and(|kind| key_matches_sig_kind(key, kind)) {
                return Err(ProtocolFault::CertificateSuite.into());
            }
            match key {
                // Not a lack of common ground: the server saw our groups.
                AnyPublicKey::Ecdsa(key) if !admits_signing_curve(groups, key.curve()) => {
                    Err(ProtocolFault::CertificateCurve.into())
                }
                // The groups limit no other kind.
                AnyPublicKey::Ecdsa(_)
                | AnyPublicKey::Rsa(_)
                | AnyPublicKey::RsaPss(..)
                | AnyPublicKey::X25519(_)
                | AnyPublicKey::MlDsa(_) => Ok(()),
            }
        })?;
        let (cr, sr) = (&hello.client_random, &hello.server_random);
        verify_signature(
            ProtocolVersion::TLSv1_2,
            THIS,
            exchange.scheme,
            &key,
            &signed_message(cr, sr, exchange.group, &exchange.point),
            &exchange.signature,
            &common.signature_policy,
        )?;
        transcript.update(message.raw);
        let server = VerifiedServer {
            certificates: self,
            scheme: exchange.scheme,
        };
        Ok((server, exchange))
    }
}

/// The `CertificateVerify` of a TLS 1.3 peer, refused before any verification work if it is
/// under a scheme that may not be there or that was not among the `offered` ones (RFC 8446
/// §4.4.3). The `rsa_pkcs1_*` ones are for signatures on certificates alone.
fn verify_message13<'a>(
    message: Received<'a>,
    offered: &[SignatureScheme],
) -> Result<CertificateVerify<'a>, Error> {
    message.require(hs_type::CERTIFICATE_VERIFY, Due::CertificateVerify)?;
    let verify = CertificateVerify::decode(message.body)?;
    if verify.scheme.is_rsa_pkcs1() {
        return Err(ProtocolFault::Pkcs1Signature.into());
    }
    if !offered.contains(&verify.scheme) {
        return Err(ProtocolFault::UnofferedScheme(HandshakeMessage::CertificateVerify).into());
    }
    Ok(verify)
}

/// Whether the leaf's public key is compatible with `kind` (matches what the
/// negotiated suite's signature half requires).
fn key_matches_sig_kind(key: &AnyPublicKey, kind: SigKind) -> bool {
    match (key, kind) {
        // A PSS-restricted leaf still authenticates `ECDHE-RSA-*` suites:
        // the ServerKeyExchange signature is verified through the registry
        // under the scheme the server chose, and the `rsa_pss_*` entries
        // honour the restriction while `rsa_pkcs1_*` refuse the key.
        (AnyPublicKey::Rsa(_) | AnyPublicKey::RsaPss(..), SigKind::Rsa) => true,
        (_, SigKind::Ecdsa) => key_fits_ecdhe_ecdsa(key),
        // Any other pairing fits no suite: reject explicitly so the
        // connection visibly fails rather than misinterpreting the leaf
        // later.
        (
            AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_),
            SigKind::Rsa,
        ) => false,
    }
}

/// Whether a client with these groups can be shown a certificate on `curve`. RFC 8422
/// §5.3 has them limit it, whatever the key exchange uses.
pub(super) fn admits_signing_curve(
    groups: &[NamedGroup],
    curve: straumr_crypto::ec::CurveId,
) -> bool {
    use straumr_crypto::ec::CurveId;
    let named = match curve {
        CurveId::P256 => NamedGroup::SECP256R1,
        CurveId::P384 => NamedGroup::SECP384R1,
        CurveId::P521 => NamedGroup::SECP521R1,
    };
    groups.contains(&named)
}

/// Who a client is, as far as the policy of the server wants to know. An anonymous one is only
/// had from a policy that takes it.
pub(crate) struct ClientIdentity(Option<ProvenClient>);

struct ProvenClient {
    chain: CertChain,
    scheme: SignatureScheme,
}

impl ClientIdentity {
    /// Which its signature was made under, if there was one.
    pub(super) fn scheme(&self) -> Option<SignatureScheme> {
        self.0.as_ref().map(|client| client.scheme)
    }
}

impl PeerEvidence for ClientIdentity {
    const FINISHED12: Label = Label::CLIENT_FINISHED;

    fn into_shown(self) -> Shown {
        Shown {
            certificates: self.0.map(|client| client.chain),
            ..Shown::default()
        }
    }
}

/// Whom a server asks for a certificate, settled once, from what its connections share. That
/// goes along, so the answer is judged by the policy that asked.
pub(super) enum Demand {
    Nobody(ClientIdentity),
    Certificate(CertificateRequested),
}

impl Demand {
    pub(super) fn of(common: &Arc<ServerCommon>) -> Self {
        match &common.client_auth {
            None => Self::Nobody(ClientIdentity(None)),
            Some(auth) => Self::Certificate(CertificateRequested {
                common: Arc::clone(common),
                auth: auth.clone(),
            }),
        }
    }
}

/// A client owes us its `Certificate`.
pub(crate) struct CertificateRequested {
    common: Arc<ServerCommon>,
    auth: ClientAuth,
}

/// What a client answers with.
pub(crate) enum ClientAnswer {
    /// Nothing, which the policy lets it. There is no `CertificateVerify` then.
    Nothing(ClientIdentity),
    Shown(JudgedClient),
}

impl CertificateRequested {
    pub(super) fn limit(&self) -> CertificateMessageLimit {
        self.auth.certificate_message
    }

    /// Takes the client's `Certificate`. One that is shown has to be good, whether or not there
    /// has to be one.
    pub(super) fn receive(
        self,
        format: CertificateFormat,
        transcript: &mut Transcript,
        message: Received<'_>,
    ) -> Result<ClientAnswer, Error> {
        // Nor a `CompressedCertificate` (RFC 8879): we never ask for one.
        message.require(hs_type::CERTIFICATE, Due::Certificate)?;
        let list = certificate_list(message.body, format, TlsRole::Server)?;
        let answer = match CertChain::new(list.into_chain()) {
            None if self.auth.required => return Err(Error::CertificateRequired),
            None => ClientAnswer::Nothing(ClientIdentity(None)),
            Some(chain) => {
                let key = Box::new(judge_client(&self.common, &self.auth.roots, &chain)?);
                ClientAnswer::Shown(JudgedClient {
                    common: self.common,
                    chain,
                    key,
                })
            }
        };
        transcript.update(message.raw);
        Ok(answer)
    }
}

/// A client whose chain is good, and which has yet to prove that it is its own.
pub(crate) struct JudgedClient {
    common: Arc<ServerCommon>,
    chain: CertChain,
    /// Of the leaf.
    key: Box<AnyPublicKey>,
}

impl JudgedClient {
    #[cfg(test)]
    pub(super) fn chain(&self) -> &CertChain {
        &self.chain
    }

    /// By the `CertificateVerify` of TLS 1.3, over the transcript as far as that, and under one
    /// of the schemes that our `CertificateRequest` `offered`.
    pub(super) fn prove13(
        self,
        offered: &[SignatureScheme],
        transcript: &mut Transcript,
        message: Received<'_>,
    ) -> Result<ClientIdentity, Error> {
        let CertificateVerify { scheme, signature } = verify_message13(message, offered)?;
        let content = certificate_verify_content(false, transcript.current_hash().as_slice());
        self.verify(ProtocolVersion::TLSv1_3, scheme, &content, signature)?;
        transcript.update(message.raw);
        Ok(self.proven(scheme))
    }

    /// The same for TLS 1.2 (RFC 5246 §7.4.8), whose signature is over the messages themselves.
    /// What was `offered` holds nothing that TLS 1.2 does not define, so this
    /// is also what refuses an ML-DSA or Brainpool-TLS-1.3 code point.
    pub(super) fn prove12(
        self,
        offered: &[SignatureScheme],
        transcript: &mut Transcript,
        message: Received<'_>,
    ) -> Result<ClientIdentity, Error> {
        const THIS: HandshakeMessage = HandshakeMessage::CertificateVerify;
        message.require(hs_type::CERTIFICATE_VERIFY, Due::CertificateVerify)?;
        let CertificateVerify { scheme, signature } = CertificateVerify::decode(message.body)?;
        if !offered.contains(&scheme) {
            return Err(ProtocolFault::UnofferedScheme(THIS).into());
        }
        let content = transcript.buffered_bytes();
        self.verify(ProtocolVersion::TLSv1_2, scheme, content, signature)?;
        transcript.update(message.raw);
        Ok(self.proven(scheme))
    }

    fn verify(
        &self,
        version: ProtocolVersion,
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_signature(
            version,
            HandshakeMessage::CertificateVerify,
            scheme,
            &self.key,
            content,
            signature,
            &self.common.signature_policy,
        )
    }

    fn proven(self, scheme: SignatureScheme) -> ClientIdentity {
        ClientIdentity(Some(ProvenClient {
            chain: self.chain,
            scheme,
        }))
    }
}

/// The one judgement of a server in a live handshake, for both versions, and
/// the only source of the key its handshake signature is checked under.
///
/// The certificate chain, its staple and the caller's verifier are all judged
/// at one reading of the clock, so there is a moment at which everything held.
/// `admit` refuses a key the negotiated parameters cannot use, before the
/// verifier is asked. That is a fault of the handshake, and nothing is said against
/// the certificate.
///
/// Whatever refuses the certificate once its list was taken, it is told here and nowhere else.
pub(super) fn judge_server(
    common: &ClientCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerCertificates,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
) -> Result<AnyPublicKey, Error> {
    let judgement = Judgement::begin();
    let verdict = server_verdict(common, name, evidence, admit, judgement);
    judgement.settle(TlsRole::Client, verdict)
}

fn server_verdict(
    common: &ClientCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerCertificates,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let policy = &common.signature_policy;
    let chain = &evidence.chain;
    let stapled = Stapled {
        ocsp: &evidence.ocsp,
        crl: evidence.crl.as_deref(),
    };
    let now = crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock);
    let key = if common.chain_status == ChainStatus::Verified {
        let trust = Trust {
            roots: &common.roots,
            crls: &common.crls,
            policy,
            issuers: &common.issuer_policy,
        };
        verify_server(
            &trust,
            chain,
            stapled,
            name.ok_or(Error::MissingServerName)?,
            common.name_check,
            now.as_ref().map_err(Clone::clone)?,
            judgement,
        )?
    } else {
        leaf_key(chain, policy)?
    };
    admit(&key)?;
    run_certificate_verifier(
        &common.peer_verifier,
        &crate::tls::PeerCertificates {
            chain,
            server_name: name,
            verification: common.server_verification(),
            name_exempt: common.name_check == NameCheck::Exempt,
            peer_is_server: true,
            stapled,
            verification_time: now.as_ref().ok(),
            judgement,
        },
    )?;
    Ok(key)
}

/// The one judgement of a client's certificate chain (RFC 8446 §4.4.2.4 / RFC
/// 5246 §7.4.6), for both versions: the built-in checks against the
/// client-auth `roots`, then the caller's verifier, at one reading of the
/// clock. Returns the leaf key its `CertificateVerify` is then checked under.
///
/// Whatever refuses the certificate once its list was taken, it is told here and nowhere else.
pub(super) fn judge_client(
    common: &crate::tls::opts::EngineCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
) -> Result<AnyPublicKey, Error> {
    let judgement = Judgement::begin();
    let verdict = client_verdict(common, roots, chain, judgement);
    judgement.settle(TlsRole::Server, verdict)
}

fn client_verdict(
    common: &crate::tls::opts::EngineCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let now =
        crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock)?;
    let trust = Trust {
        roots,
        crls: &common.crls,
        policy: &common.signature_policy,
        issuers: &common.issuer_policy,
    };
    let key = verify_client(&trust, chain.as_slice(), &now, judgement)?;
    run_certificate_verifier(
        &common.peer_verifier,
        &crate::tls::PeerCertificates {
            chain,
            server_name: None,
            verification: crate::tls::CertificateVerification::Chain,
            name_exempt: false,
            peer_is_server: false,
            stapled: Stapled::default(),
            verification_time: Some(&now),
            judgement,
        },
    )?;
    Ok(key)
}

/// Validates a client's chain for [`ChainPurpose::Client`] (a leaf carrying
/// `extKeyUsage` must list `id-kp-clientAuth`) and returns the leaf key.
pub(crate) fn verify_client(
    trust: &Trust<'_>,
    chain: &[Vec<u8>],
    time: &Time,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    Verifier::of(trust, time, ChainPurpose::Client, judgement)
        .verify(chain)
        .map(|path| path.leaf_key)
}

/// The key of the peer's leaf, which is held to the well-formedness every mode
/// requires, verified or not.
fn leaf_key(
    chain: &crate::tls::CertChain,
    policy: &SignaturePolicy,
) -> Result<AnyPublicKey, Error> {
    let at_leaf = |reason| Error::from(Fault::at(reason, 0));
    let key = decode_peer(chain.leaf()).map_err(at_leaf)?.key;
    policy
        .admit_key(Use::Handshake, &key)
        .map_err(|error| at_leaf(CertificateReason::of_key(error)))?;
    Ok(key)
}

/// What a TLS 1.3 client takes from a `CertificateRequest` (RFC 8446
/// §4.3.2), as parsed by [`parse_certificate_request_13`].
pub(crate) struct CertificateRequest13 {
    /// The `signature_algorithms` the client's `CertificateVerify` scheme is
    /// chosen from (§4.4.3).
    pub(crate) signature_algorithms: Vec<crate::tls::codec::SignatureScheme>,
}

/// Parses a TLS 1.3 `CertificateRequest` body received during the
/// handshake (RFC 8446 §4.3.2).
///
/// `certificate_request_context` MUST be empty in handshake authentication
/// (a non-empty one belongs to post-handshake authentication, which no
/// client of this crate opts into via `post_handshake_auth`), and "the
/// signature_algorithms extension MUST be specified"; a missing list is
/// [`ExtensionRule::Missing`]. "There MUST NOT be more than one extension
/// of the same type" (§4.2): a duplicated `signature_algorithms` or
/// `compress_certificate` is [`ExtensionRule::Twice`], and an
/// extension we know that does not belong here is [`ExtensionRule::Misplaced`]. Others that ask for something
/// we do not do (`status_request`, `compress_certificate`, `oid_filters`, ...)
/// are skipped, whatever their body.
pub(crate) fn parse_certificate_request_13(body: &[u8]) -> Result<CertificateRequest13, Error> {
    use crate::tls::codec::{Cursor, ExtensionType, extension as ext};
    const THIS: HandshakeMessage = HandshakeMessage::CertificateRequest;
    let mut c = Cursor::new(body);
    if !c
        .vec_u8(THIS.field(HandshakeField::RequestContext))?
        .is_empty()
    {
        return Err(ProtocolFault::RequestContext(THIS).into());
    }
    let exts = c.vec_u16(THIS.field(HandshakeField::Extensions))?;
    c.end(THIS.field(HandshakeField::Body))?;
    let mut sig_algs = None;
    for (ty, body) in crate::tls::codec::parse_extensions(exts, THIS)? {
        ext::check_request(ty, THIS)?;
        if ty == ExtensionType::SIGNATURE_ALGORITHMS {
            sig_algs = Some(ext::parse_signature_algorithms(&body, THIS.extension(ty))?);
        } else if ty == ExtensionType::SIGNATURE_ALGORITHMS_CERT {
            ext::parse_signature_algorithms(&body, THIS.extension(ty))?;
        }
    }
    let missing = ProtocolFault::Extension(
        THIS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionRule::Missing,
    );
    Ok(CertificateRequest13 {
        signature_algorithms: sig_algs.ok_or(missing)?,
    })
}

/// Runs the caller's [`CertificateVerifier`](crate::tls::CertificateVerifier)
/// (when one is installed) on the peer's X.509 chain, and is the one place that
/// interprets its answer. One that chose `internal_error` could not check,
/// whichever way it put that. A closure code, which goes out as the same alert,
/// was meant as a refusal.
pub(crate) fn run_certificate_verifier(
    verifier: &Option<alloc::sync::Arc<dyn crate::tls::CertificateVerifier>>,
    peer: &crate::tls::PeerCertificates<'_>,
) -> Result<(), Error> {
    let Some(verifier) = verifier else {
        return Ok(());
    };
    verifier.verify(peer).map_err(|answer| match answer {
        VerifierError::Refused(refusal) if refusal.chose_internal_error() => {
            Error::VerifierUnavailable(VerifierUnavailable::answered(refusal))
        }
        VerifierError::Refused(refusal) => Error::Certificate(refusal),
        VerifierError::Unavailable(cause) => Error::VerifierUnavailable(cause),
    })
}
