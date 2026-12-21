//! [`Config`] taken apart into the option groups the engine builders consume.
//!
//! `tls::Config` is one struct for both protocol versions (TLS 1.2 / 1.3)
//! and both roles, but each engine has its own config type, so a
//! hand-written builder per engine translates the shared `Config` into it.
//! Those builders used to drift: an option added to `Config` and wired into
//! one engine was silently ignored by the others. [`Config::parts`] is the
//! compile-time guard against that. It destructures `Config` **without**
//! `..`, and every builder destructures the groups it consumes the same way,
//! so adding a field to `Config` fails to compile here and then in each
//! builder, until that builder forwards the option, refuses the config (fail
//! closed), or names it in a `let _ = field;` with a comment saying why it is
//! inert for that engine.
//!
//! A field belongs to exactly one group:
//!
//! * [`CommonOpts`] - consumed by every (protocol, role) builder;
//! * [`ClientOpts`] / [`ServerOpts`] - consumed by the builders of that role.

use crate::tls::SupportedCipherSuite;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::signature_registry::SignaturePolicy;
use crate::x509::Time;

use super::config::{CertificateVerifier, ClientAuth, Clock, Config, EntropySource, Identity};
use super::connection::resumption::ResumptionSession;
use super::groups::NamedGroup;
use super::keylog::KeyLog;
use super::pki::{CrlStore, RootCertStore};
use super::psk::{ExternalPsk, PskKeyExchangeMode};
use super::secret::Secret32;
use super::signer::HandshakeSigner;
use super::version::ProtocolVersion;

use super::conn::ReplayWindow;

/// A [`Config`] borrowed as its option groups. See the [module docs](self).
pub(crate) struct ConfigParts<'a> {
    /// Options every builder consumes.
    pub common: CommonOpts<'a>,
    /// Options only client builders consume.
    pub client: ClientOpts<'a>,
    /// Options only server builders consume.
    pub server: ServerOpts<'a>,
}

/// Options that concern both roles of every protocol.
pub(crate) struct CommonOpts<'a> {
    pub clock: &'a Arc<dyn Clock>,
    pub min_version: ProtocolVersion,
    pub max_version: ProtocolVersion,
    pub identity: Option<&'a Identity>,
    pub roots: &'a RootCertStore,
    pub crls: &'a CrlStore,
    pub signature_policy: &'a SignaturePolicy,
    pub verification_time: Option<&'a Time>,
    pub alpn_protocols: &'a [Vec<u8>],
    pub record_size_limit: Option<u16>,
    pub cipher_suites: Option<&'a [SupportedCipherSuite]>,
    pub key_exchange_groups: Option<&'a [NamedGroup]>,
    pub require_extended_master_secret: bool,
    pub server_cert_type_preference: &'a super::CertTypePreference,
    pub client_cert_type_preference: &'a super::CertTypePreference,
    pub raw_public_key_spki: Option<&'a [u8]>,
    pub key_log: &'a Option<Arc<dyn KeyLog>>,
    pub rng: &'a Option<Arc<dyn EntropySource>>,
    pub signer: &'a Option<Arc<dyn HandshakeSigner>>,
    pub psk_modes: &'a [PskKeyExchangeMode],
    pub external_psks: &'a [ExternalPsk],
    pub certificate_verifier: &'a Option<Arc<dyn CertificateVerifier>>,
}

/// Options only a client consumes.
pub(crate) struct ClientOpts<'a> {
    pub server_name: Option<&'a str>,
    pub verify_certificates: bool,
    pub key_shares: Option<&'a [NamedGroup]>,
    pub expected_raw_public_keys: &'a [Vec<u8>],
    pub resumption: &'a Option<ResumptionSession>,
}

/// Options only a server consumes.
pub(crate) struct ServerOpts<'a> {
    pub client_auth: Option<&'a ClientAuth>,
    pub prefer_server_cipher_order: bool,
    pub stapled_crl: Option<&'a [u8]>,
    pub stapled_ocsp_response: Option<&'a [u8]>,
    /// Effective server key. Client authentication disables session tickets.
    pub ticket_key: Option<&'a Secret32>,
    pub ticket_lifetime: u32,
    pub max_early_data_size: u32,
    pub replay_window: Option<&'a ReplayWindow>,
    pub expected_client_raw_public_keys: &'a [Vec<u8>],
    pub preferred_key_exchange_group: Option<NamedGroup>,
}

impl Config {
    /// Borrows this config as the option groups the engine builders consume.
    ///
    /// Adding a field to `Config` fails to compile here until the field is
    /// placed in a group - and then in every builder that destructures that
    /// group. Do not add `..` to the pattern below.
    pub(crate) fn parts(&self) -> ConfigParts<'_> {
        let Config {
            clock,
            min_version,
            max_version,
            identity,
            roots,
            crls,
            signature_policy,
            server_name,
            server_auth,
            verification_time,
            client_auth,
            stapled_crl,
            stapled_ocsp_response,
            ticket_key,
            ticket_lifetime,
            max_early_data_size,
            replay_window,
            alpn_protocols,
            cipher_suites,
            prefer_server_cipher_order,
            key_shares,
            key_exchange_groups,
            record_size_limit,
            require_extended_master_secret,
            server_cert_type_preference,
            client_cert_type_preference,
            raw_public_key_spki,
            expected_raw_public_keys,
            expected_client_raw_public_keys,
            preferred_key_exchange_group,
            key_log,
            rng,
            signer,
            resumption,
            psk_modes,
            external_psks,
            certificate_verifier,
            // Worked out from the options above, not one of them.
            engines: _,
        } = self;
        ConfigParts {
            common: CommonOpts {
                clock,
                min_version: *min_version,
                max_version: *max_version,
                identity: identity.as_ref(),
                roots,
                crls,
                signature_policy,
                verification_time: verification_time.as_ref(),
                alpn_protocols,
                record_size_limit: *record_size_limit,
                cipher_suites: cipher_suites.as_deref(),
                key_exchange_groups: key_exchange_groups.as_deref(),
                require_extended_master_secret: *require_extended_master_secret,
                server_cert_type_preference,
                client_cert_type_preference,
                raw_public_key_spki: raw_public_key_spki.as_deref(),

                key_log,
                rng,
                signer,
                psk_modes,
                external_psks,
                certificate_verifier,
            },
            client: ClientOpts {
                server_name: server_name.as_deref(),
                verify_certificates: matches!(server_auth, super::config::ServerAuth::Builtin),
                key_shares: key_shares.as_deref(),
                expected_raw_public_keys,
                resumption,
            },
            server: ServerOpts {
                client_auth: client_auth.as_ref(),
                prefer_server_cipher_order: *prefer_server_cipher_order,
                stapled_crl: stapled_crl.as_deref(),
                stapled_ocsp_response: stapled_ocsp_response.as_deref(),
                ticket_key: ticket_key.as_ref().filter(|_| client_auth.is_none()),
                ticket_lifetime: *ticket_lifetime,
                max_early_data_size: *max_early_data_size,
                replay_window: replay_window.as_ref(),
                expected_client_raw_public_keys,
                preferred_key_exchange_group: *preferred_key_exchange_group,
            },
        }
    }
}
