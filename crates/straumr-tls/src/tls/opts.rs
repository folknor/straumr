//! Inputs shared by the four engines. Keep client and server trust separate.
//! A missing client-auth policy differs from one with an empty trust store.
//! Session evidence and the server name belong to individual connections.

use super::ProtocolVersion;
use super::SigningKey;
use super::codec::SignatureScheme;
use super::config::{CertificateVerification, ChainStatus, NameCheck};
use super::crypto::sign::LeafRsaForm;
use super::{
    CertTypePreference, CertificateVerifier, ClientAuth, Clock, Config, CrlStore, KeyLog,
    RecordSizeLimit, RootCertStore, Secret32, SupportedCipherSuite, TicketLifetime,
};
use crate::signature_registry::SignaturePolicy;
use crate::x509::Time;
#[cfg(test)]
use crate::{
    ec::{BoxedEcdsaPrivateKey, Ed25519PrivateKey},
    rsa::BoxedRsaPrivateKey,
};
use alloc::{sync::Arc, vec::Vec};

#[derive(Clone)]
pub(crate) struct EngineCommon {
    pub clock: Arc<dyn Clock>,
    pub roots: RootCertStore,
    pub crls: CrlStore,
    pub signature_policy: SignaturePolicy,
    pub verification_time: Option<Time>,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub record_size_limit: Option<RecordSizeLimit>,
    pub cipher_suites: Option<Vec<SupportedCipherSuite>>,
    pub server_cert_type_preference: CertTypePreference,
    pub client_cert_type_preference: CertTypePreference,
    pub raw_public_key_spki: Option<Vec<u8>>,
    pub key_log: Option<Arc<dyn KeyLog>>,
    pub certificate_verifier: Option<Arc<dyn CertificateVerifier>>,
    pub client_auth: Option<ClientAuth>,
    pub stapled_ocsp_response: Option<Vec<u8>>,
    pub request_stapled_crl: bool,
    pub ticket_lifetime: TicketLifetime,
    pub expected_client_raw_public_keys: Vec<Vec<u8>>,
    pub expected_raw_public_keys: Vec<Vec<u8>>,
    pub require_extended_master_secret: bool,

    pub client_verifier: Option<Arc<dyn CertificateVerifier>>,
    pub chain_status: ChainStatus,
    pub name_check: NameCheck,
    pub identity: Option<Arc<EngineIdentity>>,
    pub ticket_key: Option<Secret32>,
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
            server_auth,
            verification_time,
            client_auth,
            stapled_ocsp_response,
            request_stapled_crl,
            ticket_key,
            ticket_lifetime,
            alpn_protocols,
            cipher_suites,
            prefer_server_cipher_order,
            record_size_limit,
            require_extended_master_secret,
            server_cert_type_preference,
            client_cert_type_preference,
            raw_public_key_spki,
            expected_raw_public_keys,
            expected_client_raw_public_keys,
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
            max_early_data_size: _,
            replay_window: _,
            key_shares: _,
            key_exchange_groups: _,
            preferred_key_exchange_group: _,
            rng: _,
            signer: _,
            resumption: _,
            psk_modes: _,
            external_psks: _,
            // Worked out from the options above, not one of them.
            engines: _,
        } = config;

        Self {
            clock: Arc::clone(clock),
            roots: roots.clone(),
            crls: crls.clone(),
            signature_policy: signature_policy.clone(),
            verification_time: verification_time.clone(),
            alpn_protocols: alpn_protocols.clone(),
            record_size_limit: *record_size_limit,
            cipher_suites: cipher_suites.clone(),
            server_cert_type_preference: server_cert_type_preference.clone(),
            client_cert_type_preference: client_cert_type_preference.clone(),
            raw_public_key_spki: raw_public_key_spki.clone(),
            key_log: key_log.clone(),
            certificate_verifier: certificate_verifier.clone(),
            client_auth: client_auth.clone(),
            stapled_ocsp_response: stapled_ocsp_response.clone(),
            request_stapled_crl: *request_stapled_crl,
            ticket_lifetime: *ticket_lifetime,
            expected_client_raw_public_keys: expected_client_raw_public_keys.clone(),
            expected_raw_public_keys: expected_raw_public_keys.clone(),
            require_extended_master_secret: *require_extended_master_secret,

            client_verifier,
            chain_status: server_auth.chain_status(),
            name_check: server_auth.name_check(),
            identity: identity.as_ref().map(|id| {
                Arc::new(EngineIdentity::from_key(
                    id.cert_chain.clone(),
                    id.key.clone(),
                ))
            }),
            ticket_key: ticket_key
                .as_ref()
                .filter(|_| client_auth.is_none())
                .cloned(),
            prefer_client_order: !prefer_server_cipher_order,
        }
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
    chain: Option<crate::tls::CertChain>,
    /// Signing key paired with the leaf certificate.
    pub(crate) key: SigningKey,
    pub(crate) form: LeafRsaForm,
}

impl EngineIdentity {
    pub(crate) fn from_key(chain: Option<crate::tls::CertChain>, key: SigningKey) -> Self {
        Self {
            form: key.leaf_form(chain.as_ref().map_or(&[], crate::tls::CertChain::as_slice)),
            chain,
            key,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_rsa(chain: Vec<Vec<u8>>, key: BoxedRsaPrivateKey) -> Self {
        Self::from_key(crate::tls::CertChain::new(chain), SigningKey::Rsa(key))
    }

    #[cfg(test)]
    pub(crate) fn with_ecdsa(chain: Vec<Vec<u8>>, key: BoxedEcdsaPrivateKey) -> Self {
        Self::from_key(crate::tls::CertChain::new(chain), SigningKey::Ecdsa(key))
    }

    #[cfg(test)]
    pub(crate) fn with_ed25519(chain: Vec<Vec<u8>>, key: Ed25519PrivateKey) -> Self {
        Self::from_key(crate::tls::CertChain::new(chain), SigningKey::Ed25519(key))
    }

    #[cfg(test)]
    pub(crate) fn with_external(chain: Vec<Vec<u8>>, schemes: Vec<SignatureScheme>) -> Self {
        Self::from_key(
            crate::tls::CertChain::new(chain),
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

    /// Entries to send, empty for an identity without certificates.
    pub(crate) fn chain(&self) -> &[Vec<u8>] {
        self.chain
            .as_ref()
            .map_or(&[], crate::tls::CertChain::as_slice)
    }

    /// Access for the TLS 1.2 client.
    pub(crate) fn key(&self) -> &SigningKey {
        &self.key
    }
}
