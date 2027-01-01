//! Inputs shared by the four engines, by role where a role has its own. The trust of a
//! client and that of a server are different types.
//! A server without a client-auth policy asks nobody for a certificate.
//! The server name belongs to individual connections.

use super::ProtocolVersion;
use super::SigningKey;
use super::codec::SignatureScheme;
use super::config::Common;
use super::{CertificateMessageLimit, ClientAuth, Error, Identity, Trust};
use crate::signature_registry::{Use, find_by_tls_scheme};
use straumr_pki::ChainRules;

use alloc::{sync::Arc, vec::Vec};
use straumr_crypto::keys::AnyPublicKey;

/// What the engines of both roles have.
#[derive(Clone)]
pub(crate) struct EngineCommon {
    settings: Common,
    pub rules: ChainRules,
}
impl core::ops::Deref for EngineCommon {
    type Target = Common;
    fn deref(&self) -> &Common {
        &self.settings
    }
}
/// What the client engines have. There is no value to start from: a setting
/// that was forgotten would come out as its default, and nobody would see it.
#[derive(Clone)]
pub(crate) struct ClientCommon {
    pub core: EngineCommon,
    pub alpn_protocols: super::config::AlpnOffer,
    /// The only copy: the hello asks for what the judgement will use.
    pub trust: Trust,
    pub certificate_message: CertificateMessageLimit,
    pub identity: Option<Arc<EngineIdentity>>,
}

/// What the server engines have, as [`ClientCommon`]. Without `client_auth` a server asks
/// nobody for a certificate, so that one least of all may be forgotten.
#[derive(Clone)]
pub(crate) struct ServerCommon {
    pub core: EngineCommon,
    pub client_auth: Option<ClientAuth>,
    pub stapled_ocsp_response: Option<Arc<[u8]>>,
    pub prefer_client_order: bool,
}

macro_rules! has_core {
    ($($ty:ty),*) => { $(
        impl core::ops::Deref for $ty {
            type Target = EngineCommon;
            fn deref(&self) -> &EngineCommon {
                &self.core
            }
        }
    )* };
}
has_core!(ClientCommon, ServerCommon);

impl EngineCommon {
    pub(crate) fn new(common: &Common, rules: ChainRules) -> Self {
        Self {
            settings: common.clone(),
            rules,
        }
    }
}

/// The configured identity and its signing form, shared across versions and roles.
#[derive(Clone)]
pub(crate) struct EngineIdentity {
    /// Certificate chain (leaf first), DER-encoded.
    chain: crate::tls::CertChain,
    /// Signing key paired with the leaf certificate.
    pub(crate) key: Arc<SigningKey>,
    /// What it signs with and the policy permits, by version. Its own order counts.
    pub(crate) signing: super::policy::SigningSchemes,
    /// See [`chain_is_listed`](Self::chain_is_listed). `None` within if nothing that a
    /// server lists would do.
    needed: Option<Vec<SignatureScheme>>,
    /// The key of the leaf.
    leaf: AnyPublicKey,
}

impl EngineIdentity {
    pub(crate) fn new(identity: &Identity, signing: super::policy::SigningSchemes) -> Self {
        Self {
            signing,
            chain: identity.chain().clone(),
            key: Arc::clone(identity.key()),
            needed: super::shown::schemes(identity.shown()),
            leaf: identity.leaf_key().clone(),
        }
    }

    /// What to sign a handshake of `version` with, for a peer that takes `offered`. With
    /// nothing in common a client sends no certificate, and a server refuses.
    pub(crate) fn negotiate(
        &self,
        version: ProtocolVersion,
        offered: &[SignatureScheme],
    ) -> Option<SignatureScheme> {
        let accepted = |scheme: &SignatureScheme| offered.contains(scheme);
        match version {
            ProtocolVersion::TLSv1_2 => self.signing.tls12.as_ref()?.schemes().find(accepted),
            ProtocolVersion::TLSv1_3 => self.signing.tls13.as_ref()?.schemes().find(accepted),
        }
    }

    /// Whether `signature`, which came from outside of this crate, is by the key of the leaf.
    /// A peer would find out as well, but from a faulty one it can learn the key. What the
    /// signer was shown is no evidence of what it was asked, so `scheme` and `content` come
    /// from the handshake.
    pub(crate) fn check_own_signature(
        &self,
        scheme: SignatureScheme,
        content: &[u8],
        signature: straumr_crypto::signature::Signature<'_>,
    ) -> Result<(), Error> {
        // Only TLS 1.3 waits for one. Whether the policy permits it was settled when the
        // scheme was chosen. The message has 16 bits for the length.
        let algorithm = find_by_tls_scheme(ProtocolVersion::TLSv1_3, Use::Proof, scheme)
            .and_then(|algorithm| algorithm.with_key(&self.leaf))
            .filter(|_| u16::try_from(signature.0.len()).is_ok())
            .ok_or(Error::OwnSignatureInvalid)?;
        algorithm
            .verify(content, signature)
            .map_err(|_| Error::OwnSignatureInvalid)
    }

    /// Whether a TLS 1.2 server listed what every certificate is signed with (RFC 5246
    /// §7.4.4). One that cannot be read or named is not listed. Those that signed
    /// themselves are exempt, whatever the key signs the handshake with: such a signature
    /// vouches for nothing, and servers with a pin on one accept it without having listed it.
    /// A server that holds to its list for that one too refuses us, as it does one that it
    /// has no pin on.
    pub(crate) fn chain_is_listed(&self, listed: &[SignatureScheme]) -> bool {
        self.needed
            .as_ref()
            .is_some_and(|needed| needed.iter().all(|scheme| listed.contains(scheme)))
    }

    /// The certificates to send, leaf first.
    pub(crate) fn chain(&self) -> &crate::tls::CertChain {
        &self.chain
    }

    /// What it signs with.
    pub(crate) fn key(&self) -> &SigningKey {
        &self.key
    }
}

impl ServerCommon {
    pub(crate) fn suite_order(&self) -> crate::tls::Role {
        if self.prefer_client_order {
            crate::tls::Role::Client
        } else {
            crate::tls::Role::Server
        }
    }
}

#[cfg(test)]
impl EngineIdentity {
    /// Engine fixtures allow all implemented schemes. Even malformed chain
    /// fixtures use the production selection path with a concrete key.
    pub(crate) fn from_key(chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        use crate::signature_registry::{AlgorithmId, SignaturePolicy};
        let policy = AlgorithmId::ALL
            .iter()
            .fold(SignaturePolicy::empty().with_min_rsa_bits(256), |p, &id| {
                p.permit(id)
            });
        let identity = Identity::new(chain.clone(), key.clone())
            .unwrap_or_else(|_| Identity::unchecked(chain, key));
        let signing =
            super::policy::SigningSchemes::new(Some(&identity), super::Versions::Both, &policy);
        Self::new(&identity, signing)
    }
}
