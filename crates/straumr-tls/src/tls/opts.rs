//! Inputs shared by the four engines, by role where a role has its own. The trust of a
//! client and that of a server are different types.
//! A server without a client-auth policy asks nobody for a certificate.
//! The server name belongs to individual connections.

use super::ProtocolVersion;
use super::SigningKey;
use super::codec::SignatureScheme;
use super::config::{CertificateVerification, ChainStatus, Common, NameCheck};
use super::{
    CertificateMessageLimit, CertificateVerifier, ClientAuth, CrlStore, Error, Identity,
    IssuerPolicy, KeyLog, RecordSizeLimit, RootCertStore, WallClock,
};
use crate::signature_registry::{SignaturePolicy, Use, find_by_tls_scheme, operation};
use crate::x509::Time;
use alloc::{sync::Arc, vec::Vec};
use straumr_crypto::keys::AnyPublicKey;
#[cfg(test)]
use straumr_crypto::{ec::EcdsaPrivateKey, rsa::RsaPrivateKey};

/// What the engines of both roles have.
#[derive(Clone)]
pub(crate) struct EngineCommon {
    pub clock: Arc<dyn WallClock>,
    pub crls: CrlStore,
    pub signature_policy: SignaturePolicy,
    pub issuer_policy: IssuerPolicy,
    pub verification_time: Option<Time>,
    pub record_size_limit: Option<RecordSizeLimit>,
    pub key_log: Option<Arc<dyn KeyLog>>,
    pub require_extended_master_secret: bool,

    /// The verifier that this engine asks about its peer, whichever role it has.
    pub peer_verifier: Option<Arc<dyn CertificateVerifier>>,
}

/// What the client engines have. There is no value to start from but in tests: a setting
/// that was forgotten would come out as its default, and nobody would see it.
#[derive(Clone)]
pub(crate) struct ClientCommon {
    pub core: EngineCommon,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub roots: RootCertStore,
    pub request_stapled_crl: bool,
    pub certificate_message: CertificateMessageLimit,
    pub chain_status: ChainStatus,
    pub name_check: NameCheck,
    pub identity: Option<Arc<EngineIdentity>>,
}

/// What the server engines have, as [`ClientCommon`]. Without `client_auth` a server asks
/// nobody for a certificate, so that one least of all may be forgotten.
#[derive(Clone)]
#[cfg_attr(test, derive(Default))]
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

        #[cfg(test)]
        impl core::ops::DerefMut for $ty {
            fn deref_mut(&mut self) -> &mut EngineCommon {
                &mut self.core
            }
        }
    )* };
}
has_core!(ClientCommon, ServerCommon);

impl EngineCommon {
    /// Each role says which verifier its engine runs. It is an argument, so that none can
    /// forget it: a client with a platform verifier must not run the callback in `common`,
    /// and a server without its callback would accept what that refuses.
    pub(crate) fn new(
        common: &Common,
        peer_verifier: Option<Arc<dyn CertificateVerifier>>,
        signatures: SignaturePolicy,
        issuers: IssuerPolicy,
    ) -> Self {
        // Exhaustive, so that no setting is forgotten.
        let Common {
            clock,
            rng: _,
            crls,
            verification_time,
            record_size_limit,
            require_extended_master_secret,
            key_log,
            certificate_verifier: _,
        } = common;
        Self {
            clock: Arc::clone(clock),
            crls: crls.clone(),
            signature_policy: signatures,
            issuer_policy: issuers,
            verification_time: *verification_time,
            record_size_limit: *record_size_limit,
            key_log: key_log.clone(),
            peer_verifier,
            require_extended_master_secret: *require_extended_master_secret,
        }
    }

    /// The rules that a peer is judged by, with these roots.
    pub(crate) fn policy_over(&self, roots: &RootCertStore) -> super::CertificatePolicy {
        super::CertificatePolicy::new(roots.clone())
            .with_crls(self.crls.clone())
            .with_signature_policy(self.signature_policy.clone())
            .expect("implicit issuer policy")
            .with_issuer_policy(self.issuer_policy.clone())
            .expect("resolved issuer policy")
    }
}

impl ClientCommon {
    /// Whether a client asks for OCSP responses. It has to refuse the server over one
    /// it asked for that does not satisfy it (RFC 6066 §8), so not if the built-in
    /// check could judge none: a certificate trusted as itself has no issuer that
    /// could sign one. A server that staples it unasked breaks the protocol.
    pub(crate) fn requests_ocsp(&self) -> bool {
        self.chain_status == ChainStatus::Unchecked || self.roots.has_issuer()
    }

    /// What the client engines have established about a server's X.509 chain
    /// once their own checks passed.
    pub(crate) fn server_verification(&self) -> CertificateVerification {
        match (self.chain_status, self.name_check) {
            (ChainStatus::Unchecked, _) => CertificateVerification::Unchecked,
            (ChainStatus::Verified, NameCheck::Exempt) => CertificateVerification::Chain,
            (ChainStatus::Verified, NameCheck::Required) => CertificateVerification::ChainAndName,
        }
    }
}

#[cfg(test)]
impl Default for EngineCommon {
    fn default() -> Self {
        Self::new(
            &Common::default(),
            None,
            SignaturePolicy::modern(),
            IssuerPolicy::default(),
        )
    }
}

#[cfg(test)]
impl Default for ClientCommon {
    fn default() -> Self {
        Self {
            core: EngineCommon::default(),
            alpn_protocols: Vec::new(),
            roots: RootCertStore::new(),
            request_stapled_crl: false,
            certificate_message: CertificateMessageLimit::DEFAULT,
            chain_status: ChainStatus::Verified,
            name_check: NameCheck::Required,
            identity: None,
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
    pub(crate) schemes12: Vec<SignatureScheme>,
    pub(crate) schemes13: Vec<SignatureScheme>,
    /// See [`chain_is_listed`](Self::chain_is_listed). `None` within if nothing that a
    /// server lists would do.
    needed: Option<Vec<SignatureScheme>>,
    /// The key of the leaf. `None` only in tests, for one that signs with another key.
    leaf: Option<AnyPublicKey>,
    /// Signs with the first scheme it has, whatever the peer offered.
    #[cfg(test)]
    insists: bool,
}

impl EngineIdentity {
    pub(crate) fn new(identity: &Identity, signing: super::policy::SigningSchemes) -> Self {
        Self {
            schemes12: signing.tls12,
            schemes13: signing.tls13,
            chain: identity.chain().clone(),
            key: Arc::clone(identity.key()),
            needed: identity.shown().schemes(),
            leaf: identity.leaf_key().cloned(),
            #[cfg(test)]
            insists: identity.insists(),
        }
    }

    /// One that no policy was asked about, and whose certificates need not be any.
    #[cfg(test)]
    pub(crate) fn from_key(chain: crate::tls::CertChain, key: SigningKey) -> Self {
        let form = key.leaf_form(chain.as_slice());
        Self {
            schemes12: key.schemes(ProtocolVersion::TLSv1_2, Some(form)),
            schemes13: key.schemes(ProtocolVersion::TLSv1_3, Some(form)),
            needed: super::shown::ShownChain::of(&super::shown::read_chain(chain.as_slice()))
                .unwrap()
                .schemes(),
            leaf: None,
            chain,
            key: Arc::new(key),
            insists: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_rsa(chain: Vec<Vec<u8>>, key: RsaPrivateKey) -> Self {
        Self::from_key(
            crate::tls::CertChain::new(chain).unwrap(),
            SigningKey::Rsa(key),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_ecdsa(chain: Vec<Vec<u8>>, key: EcdsaPrivateKey) -> Self {
        Self::from_key(
            crate::tls::CertChain::new(chain).unwrap(),
            SigningKey::Ecdsa(key),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_external(chain: Vec<Vec<u8>>, schemes: Vec<SignatureScheme>) -> Self {
        Self::from_key(
            crate::tls::CertChain::new(chain).unwrap(),
            SigningKey::External { schemes },
        )
    }

    /// What to sign a handshake of `version` with, for a peer that takes `offered`. With
    /// nothing in common a client sends no certificate, and a server refuses.
    pub(crate) fn negotiate(
        &self,
        version: super::version::Version,
        offered: &[SignatureScheme],
    ) -> Option<SignatureScheme> {
        let own = match version {
            super::version::Version::Tls12 => &self.schemes12,
            super::version::Version::Tls13 => &self.schemes13,
        };
        #[cfg(test)]
        if self.insists {
            return own.first().copied();
        }
        own.iter().copied().find(|s| offered.contains(s))
    }

    /// Whether `signature`, which came from outside of this crate, is by the key of the leaf.
    /// A peer would find out as well, but from a faulty one it can learn the key. What the
    /// signer was shown is no evidence of what it was asked, so `scheme` and `content` come
    /// from the handshake.
    pub(crate) fn check_own_signature(
        &self,
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let Some(leaf) = &self.leaf else {
            return if cfg!(test) {
                Ok(())
            } else {
                Err(Error::OwnSignatureInvalid)
            };
        };
        // Only TLS 1.3 waits for one. Whether the policy permits it was settled when the
        // scheme was chosen. The message has 16 bits for the length.
        let algorithm = find_by_tls_scheme(ProtocolVersion::TLSv1_3, Use::Handshake, scheme)
            .filter(|&algorithm| operation(Use::Handshake, algorithm, leaf).is_some())
            .filter(|_| u16::try_from(signature.len()).is_ok())
            .ok_or(Error::OwnSignatureInvalid)?;
        algorithm
            .verify(leaf, content, signature)
            .map_err(|_| Error::OwnSignatureInvalid)
    }

    /// Whether a TLS 1.2 server listed what every certificate is signed with (RFC 5246
    /// §7.4.4). One that cannot be read or named is not listed. Those that signed
    /// themselves are exempt: such a signature vouches for nothing, and servers with a
    /// pin on one accept it without having listed it.
    pub(crate) fn chain_is_listed(&self, listed: &[SignatureScheme]) -> bool {
        self.needed
            .as_ref()
            .is_some_and(|needed| needed.iter().all(|scheme| listed.contains(scheme)))
    }

    /// The certificates to send, leaf first.
    pub(crate) fn chain(&self) -> &[Vec<u8>] {
        self.chain.as_slice()
    }

    /// Access for the TLS 1.2 client.
    pub(crate) fn key(&self) -> &SigningKey {
        &self.key
    }
}
