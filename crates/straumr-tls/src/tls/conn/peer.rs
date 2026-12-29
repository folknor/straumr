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
use crate::tls::config::PeerRole;
use crate::tls::crypto::Sender;
use crate::tls::crypto::{SigKind, Transcript, certificate_verify_content, verify_signature};
use crate::tls::opts::{ClientCommon, ServerCommon};
use crate::tls::pki::{CertificateReason, Fault, Judgement, RootCertStore, decode_peer};
use crate::tls::pki::{ServerIdentityCheck, Stapled, Trust, verify_client, verify_server};
use crate::tls::{
    CertChain, CertificateMessageLimit, ClientAuth, Due, Error, HandshakeMessage, ProtocolFault,
    ProtocolVersion, VerifierError,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;
use straumr_diagnostics::TlsRole;

mod evaluate;
mod presented;
pub(super) use evaluate::{judge_client, judge_server};
pub(crate) use presented::ServerCertificates;
use presented::certificate_list;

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
            certificates: ServerCertificates::bare(chain),
            scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        }
    }
}

impl PeerEvidence for VerifiedServer {
    const FINISHED12: Sender = Sender::Server;

    fn into_shown(self) -> Shown {
        Shown::Server(self.certificates.for_reporting())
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
            &certificate_verify_content(Sender::Server, &transcript.current_hash()),
            signature,
            &common.signature_policy,
        )?;
        transcript.update(message.raw());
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
        let exchange = ServerKeyExchange::decode(message.body())?;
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
            if kind.is_none() || SigKind::of(key) != kind {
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
        verify_signature(
            ProtocolVersion::TLSv1_2,
            THIS,
            exchange.scheme,
            &key,
            &signed_message(hello.randoms(), exchange.group, &exchange.point),
            &exchange.signature,
            &common.signature_policy,
        )?;
        transcript.update(message.raw());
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
    let verify = CertificateVerify::decode(message.body())?;
    if verify.scheme.is_rsa_pkcs1() {
        return Err(ProtocolFault::Pkcs1Signature.into());
    }
    if !offered.contains(&verify.scheme) {
        return Err(ProtocolFault::UnofferedScheme(HandshakeMessage::CertificateVerify).into());
    }
    Ok(verify)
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
    const FINISHED12: Sender = Sender::Client;

    fn into_shown(self) -> Shown {
        self.0
            .map_or(Shown::None, |client| Shown::Client(client.chain))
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
        let list = certificate_list(message.body(), format, TlsRole::Server)?;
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
        transcript.update(message.raw());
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
        let content = certificate_verify_content(Sender::Client, &transcript.current_hash());
        self.verify(ProtocolVersion::TLSv1_3, scheme, &content, signature)?;
        transcript.update(message.raw());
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
        let CertificateVerify { scheme, signature } = CertificateVerify::decode(message.body())?;
        if !offered.contains(&scheme) {
            return Err(ProtocolFault::UnofferedScheme(THIS).into());
        }
        let content = transcript.buffered_bytes();
        self.verify(ProtocolVersion::TLSv1_2, scheme, content, signature)?;
        transcript.update(message.raw());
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
