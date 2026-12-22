//! Inputs shared by the four engines. Keep client and server trust separate.
//! A missing client-auth policy differs from one with an empty trust store.
//! The server name belongs to individual connections.

use super::ProtocolVersion;
use super::SigningKey;
use super::codec::SignatureScheme;
use super::config::{CertificateVerification, ChainStatus, Common, NameCheck};
use super::{
    CertificateVerifier, ClientAuth, Clock, CrlStore, Identity, IssuerPolicy, KeyLog,
    RecordSizeLimit, RootCertStore,
};
use crate::signature_registry::SignaturePolicy;
use crate::x509::Time;
#[cfg(test)]
use crate::{ec::BoxedEcdsaPrivateKey, rsa::BoxedRsaPrivateKey};
use alloc::{sync::Arc, vec::Vec};

#[derive(Clone)]
pub(crate) struct EngineCommon {
    pub clock: Arc<dyn Clock>,
    pub roots: RootCertStore,
    pub crls: CrlStore,
    pub signature_policy: SignaturePolicy,
    pub issuer_policy: IssuerPolicy,
    pub verification_time: Option<Time>,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub record_size_limit: Option<RecordSizeLimit>,
    pub key_log: Option<Arc<dyn KeyLog>>,
    pub certificate_verifier: Option<Arc<dyn CertificateVerifier>>,
    pub client_auth: Option<ClientAuth>,
    pub stapled_ocsp_response: Option<Vec<u8>>,
    pub request_stapled_crl: bool,
    pub require_extended_master_secret: bool,

    pub client_verifier: Option<Arc<dyn CertificateVerifier>>,
    pub chain_status: ChainStatus,
    pub name_check: NameCheck,
    pub identity: Option<Arc<EngineIdentity>>,
    pub prefer_client_order: bool,
}

impl EngineCommon {
    /// What both roles have. The rest is that of a client or a server with nothing else
    /// set, and for the role to fill in.
    pub(crate) fn of(common: &Common, signatures: SignaturePolicy, issuers: IssuerPolicy) -> Self {
        // Exhaustive, so that no setting is forgotten.
        let Common {
            clock,
            rng: _,
            crls,
            verification_time,
            alpn_protocols,
            record_size_limit,
            require_extended_master_secret,
            key_log,
            certificate_verifier,
        } = common;
        Self {
            clock: Arc::clone(clock),
            crls: crls.clone(),
            signature_policy: signatures,
            issuer_policy: issuers,
            verification_time: verification_time.clone(),
            alpn_protocols: alpn_protocols.clone(),
            record_size_limit: *record_size_limit,
            key_log: key_log.clone(),
            certificate_verifier: certificate_verifier.clone(),
            require_extended_master_secret: *require_extended_master_secret,

            roots: RootCertStore::new(),
            client_auth: None,
            stapled_ocsp_response: None,
            request_stapled_crl: false,
            client_verifier: None,
            chain_status: ChainStatus::Verified,
            name_check: NameCheck::Required,
            identity: None,
            prefer_client_order: false,
        }
    }

    /// The rules that a peer is judged by, with these roots.
    pub(crate) fn policy_over(&self, roots: &RootCertStore) -> super::CertificatePolicy {
        super::CertificatePolicy::new(roots.clone())
            .with_crls(self.crls.clone())
            .with_signature_policy(self.signature_policy.clone())
            .with_issuer_policy(self.issuer_policy.clone())
    }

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
        Self::of(
            &Common::default(),
            SignaturePolicy::modern(),
            IssuerPolicy::default(),
        )
    }
}

/// The configured identity and its signing form, shared across versions and roles.
#[derive(Clone)]
pub(crate) struct EngineIdentity {
    /// Certificate chain (leaf first), DER-encoded.
    chain: crate::tls::CertChain,
    /// Signing key paired with the leaf certificate.
    pub(crate) key: SigningKey,
    /// What it signs with and the policy permits, by version. Its own order counts.
    pub(crate) schemes12: Vec<SignatureScheme>,
    pub(crate) schemes13: Vec<SignatureScheme>,
    /// See [`chain_is_listed`](Self::chain_is_listed). `None` within if nothing that a
    /// server lists would do.
    needed: std::sync::OnceLock<Option<Vec<SignatureScheme>>>,
    /// Signs with the first scheme it has, whatever the peer offered.
    #[cfg(test)]
    insists: bool,
}

/// The schemes for the signatures on the certificates of `chain`.
fn needed_schemes(chain: &[Vec<u8>]) -> Option<Vec<SignatureScheme>> {
    use crate::rsa::RsaPolicy;
    use crate::x509::Certificate;
    // All of a certificate has to be readable. Its outer algorithm alone could name one that
    // it does not have inside.
    let certs = chain.iter().map(|der| Certificate::parse_der(der).ok());
    let certs: Vec<Certificate> = certs.collect::<Option<_>>()?;
    let key = |cert: &Certificate| {
        cert.subject_public_key_with_rsa_policy(&RsaPolicy::LEGACY)
            .ok()
    };
    let mut needed = Vec::new();
    for cert in &certs {
        // The names alone are the same in a certificate for the next key of a CA.
        if cert.is_self_issued() == Ok(true)
            && key(cert).is_some_and(|own| cert.verify_signature_with(&own).is_ok())
        {
            continue;
        }
        let name = cert.issuer_der().ok()?;
        let mut above = certs.iter().filter(|c| c.subject_der() == Ok(name));
        let signer = above.find_map(|c| key(c).filter(|k| cert.verify_signature_with(k).is_ok()));
        let algorithm = cert.signature_algorithm().ok()?;
        needed.extend(crate::signature_registry::tls12_names(
            &algorithm,
            signer.as_ref(),
        )?);
    }
    Some(needed)
}

impl EngineIdentity {
    pub(crate) fn new(identity: &Identity, policy: &SignaturePolicy) -> Self {
        Self {
            schemes12: identity.schemes(ProtocolVersion::TLSv1_2, policy),
            schemes13: identity.schemes(ProtocolVersion::TLSv1_3, policy),
            chain: identity.chain().clone(),
            key: identity.key().clone(),
            needed: std::sync::OnceLock::new(),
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
            chain,
            key,
            needed: std::sync::OnceLock::new(),
            insists: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_rsa(chain: Vec<Vec<u8>>, key: BoxedRsaPrivateKey) -> Self {
        Self::from_key(
            crate::tls::CertChain::new(chain).unwrap(),
            SigningKey::Rsa(key),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_ecdsa(chain: Vec<Vec<u8>>, key: BoxedEcdsaPrivateKey) -> Self {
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
        version: ProtocolVersion,
        offered: &[SignatureScheme],
    ) -> Option<SignatureScheme> {
        let own = if version == ProtocolVersion::TLSv1_2 {
            &self.schemes12
        } else {
            &self.schemes13
        };
        #[cfg(test)]
        if self.insists {
            return own.first().copied();
        }
        own.iter().copied().find(|s| offered.contains(s))
    }

    /// Whether a TLS 1.2 server listed what every certificate is signed with (RFC 5246
    /// §7.4.4). One that cannot be read or named is not listed. Those that signed
    /// themselves are exempt: such a signature vouches for nothing, and servers with a
    /// pin on one accept it without having listed it.
    pub(crate) fn chain_is_listed(&self, listed: &[SignatureScheme]) -> bool {
        let needed = self.needed.get_or_init(|| needed_schemes(self.chain()));
        needed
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
