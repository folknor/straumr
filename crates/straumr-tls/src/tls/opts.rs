//! Inputs shared by the four engines. Keep client and server trust separate.
//! A missing client-auth policy differs from one with an empty trust store.
//! The server name belongs to individual connections.

use super::ProtocolVersion;
use super::SigningKey;
use super::codec::SignatureScheme;
use super::config::{CertificateVerification, ChainStatus, NameCheck};
use super::crypto::sign::LeafRsaForm;
use super::{
    CertificateVerifier, ClientAuth, Clock, Config, CrlStore, IssuerPolicy, KeyLog,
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
    pub(crate) fn new(
        config: &Config,
        client_verifier: Option<Arc<dyn CertificateVerifier>>,
    ) -> Self {
        let Config {
            clock,
            identity,
            roots,
            crls,
            signature_policy,
            issuer_policy,
            server_auth,
            verification_time,
            client_auth,
            stapled_ocsp_response,
            request_stapled_crl,
            alpn_protocols,
            prefer_server_cipher_order,
            record_size_limit,
            require_extended_master_secret,
            key_log,
            certificate_verifier,
            // The facade, version planning and version-specific engines
            // consume these fields directly. Keep the match exhaustive.
            min_version: _,
            max_version: _,
            server_name: _,
            stapled_crl: _,
            #[cfg(test)]
                chain_ocsp_responses: _,
            cipher_suites: _,
            key_shares: _,
            key_exchange_groups: _,
            rng: _,
            signer: _,
            // Worked out from the options above, not one of them.
            engines: _,
        } = config;

        Self {
            clock: Arc::clone(clock),
            roots: roots.clone(),
            crls: crls.clone(),
            signature_policy: signature_policy.clone(),
            issuer_policy: issuer_policy.clone(),
            verification_time: verification_time.clone(),
            alpn_protocols: alpn_protocols.clone(),
            record_size_limit: *record_size_limit,
            key_log: key_log.clone(),
            certificate_verifier: certificate_verifier.clone(),
            client_auth: client_auth.clone(),
            stapled_ocsp_response: stapled_ocsp_response.clone(),
            request_stapled_crl: *request_stapled_crl,
            require_extended_master_secret: *require_extended_master_secret,

            client_verifier,
            chain_status: server_auth.chain_status(),
            name_check: server_auth.name_check(),
            identity: identity.as_ref().and_then(|id| {
                // `Config::validate` refuses an identity without a chain.
                let chain = id.cert_chain.clone()?;
                Some(Arc::new(EngineIdentity::from_key(chain, id.key.clone())))
            }),
            prefer_client_order: !prefer_server_cipher_order,
        }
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
        Self::new(&Config::default(), None)
    }
}

/// The configured identity and its signing form, shared across versions and roles.
#[derive(Clone)]
pub(crate) struct EngineIdentity {
    /// Certificate chain (leaf first), DER-encoded.
    chain: crate::tls::CertChain,
    /// Signing key paired with the leaf certificate.
    pub(crate) key: SigningKey,
    pub(crate) form: LeafRsaForm,
    /// See [`chain_is_listed`](Self::chain_is_listed). `None` within if nothing that a
    /// server lists would do.
    needed: std::sync::OnceLock<Option<Vec<SignatureScheme>>>,
}

/// The schemes for the signatures on the certificates of `chain`.
fn needed_schemes(chain: &[Vec<u8>]) -> Option<Vec<SignatureScheme>> {
    use crate::rsa::RsaPolicy;
    use crate::x509::Certificate;
    let certs = chain
        .iter()
        .map(|der| Certificate::from_der(der.clone()).ok());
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
    pub(crate) fn from_key(chain: crate::tls::CertChain, key: SigningKey) -> Self {
        Self {
            form: key.leaf_form(chain.as_slice()),
            chain,
            key,
            needed: std::sync::OnceLock::new(),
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

    /// No overlap with the CertificateRequest means an empty Certificate.
    pub(crate) fn scheme_for_request(
        &self,
        offered: &[SignatureScheme],
    ) -> Option<SignatureScheme> {
        self.key
            .negotiate(ProtocolVersion::TLSv1_3, self.form, offered)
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
