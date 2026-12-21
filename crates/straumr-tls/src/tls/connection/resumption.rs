//! Resumption evidence: what a client keeps with a session about the
//! server it authenticated, and the rule for offering that session again.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::config::Config;
use super::super::conn::ResumptionSessionKind;
use super::super::error::Error;

/// An opaque, resumable TLS session captured from a completed
/// client handshake.
///
/// Obtain one with [`Connection::take_session`] after the handshake finishes,
/// persist it, and prime a later connection to the same server by passing it
/// to [`ConfigBuilder::resumption_session`](crate::tls::ConfigBuilder::resumption_session). A (D)TLS 1.3 session
/// resumes via PSK (RFC 8446 §2.2, RFC 9147 §5); a (D)TLS 1.2 session via an
/// RFC 5077 ticket. The contents are protocol- and version-specific (a
/// session only resumes on the protocol that issued it) and deliberately not
/// inspectable.
#[derive(Clone)]
pub struct ResumptionSession(pub(super) ResumptionSessionKind, pub(super) Arc<Evidence>);

#[cfg_attr(test, derive(Clone))]
/// What a fresh handshake established about the server, kept with the
/// session so a resumption can be checked against it again.
pub(super) struct Evidence {
    pub(super) issued: u64,
    pub(super) verified: crate::tls::config::ChainStatus,
    pub(super) chain: Vec<Vec<u8>>,
    pub(super) staple: Option<Vec<u8>>,
}

/// How a client connection records the evidence of the session it takes.
pub(super) struct Capture {
    pub(super) issued: u64,
    pub(super) verified: crate::tls::config::ChainStatus,
    pub(super) offered: Option<Arc<Evidence>>,
}

impl ResumptionSession {
    pub(super) fn valid(
        &self,
        config: &Config,
        name: Option<&str>,
        now: u64,
        verified: crate::tls::config::ChainStatus,
    ) -> bool {
        let evidence = &self.1;
        if evidence.verified != verified || !self.0.evidence_current(evidence.issued, now) {
            return false;
        }
        if verified == crate::tls::config::ChainStatus::Unchecked {
            return true;
        }
        let Some(name) = name else {
            return false;
        };
        let time = config
            .verification_time
            .clone()
            .unwrap_or_else(|| crate::x509::Time::from_unix(now));
        // The live handshake's sequence, over the evidence it captured. The
        // evidence holds no stapled CRLs, so only the configured ones count.
        let trust = super::super::conn::peer::Trust {
            roots: &config.roots,
            crls: &config.crls,
            policy: &config.signature_policy,
        };
        let chain = &evidence.chain;
        let Ok(leaf) = super::super::conn::peer::parse_leaf(chain) else {
            return false;
        };
        let Ok(verified) =
            super::super::conn::peer::verify_server(&trust, chain, leaf, name, &time)
        else {
            return false;
        };
        evidence
            .staple
            .as_deref()
            .is_none_or(|staple| verified.check_staple(&trust, staple, &time).is_ok())
    }
}

/// What one client connection takes from its configuration beyond the
/// shared engine configurations: the normalised server name, the session
/// it offers (if still usable) and how to capture the next one.
pub(super) struct PreparedClient {
    pub(super) name: Option<String>,
    pub(super) resumption: Option<ResumptionSession>,
    pub(super) capture: Option<Capture>,
}

pub(super) fn prepare_client(cfg: &Config) -> Result<PreparedClient, Error> {
    let name = match cfg.server_name.as_deref() {
        Some(name) if !name.is_empty() => Some(super::super::pki::reference_name(name)?),
        other => other.map(String::from),
    };
    // A remote server may restore a client identity from a ticket. Never
    // export one from a credentialed configuration or import one into it.
    let anonymous_client = cfg.identity.is_none()
        && cfg.signer.is_none()
        && cfg.raw_public_key_spki.is_none()
        && cfg.client_cert_type_preference.is_x509_only();
    // Only a plain X.509 server checked by the built-in verifier leaves
    // evidence resumption can check again; a platform verifier runs as a
    // certificate verifier too.
    let plain_x509 = !cfg.server_trust_has_alternates() && !cfg.server_auth.runs_own_verifier();
    let Some(issued) = cfg
        .clock
        .unix_seconds()
        .filter(|_| plain_x509 && anonymous_client)
    else {
        if cfg.resumption.is_some() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsResumptionDiscarded {
                eligible: false,
            });
        }
        return Ok(PreparedClient {
            name,
            resumption: None,
            capture: None,
        });
    };
    let verified = cfg.server_auth.chain_status();
    let mut resumption = cfg.resumption.clone();
    if resumption
        .as_ref()
        .is_some_and(|s| !s.valid(cfg, name.as_deref(), issued, verified))
    {
        resumption = None;
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsResumptionDiscarded {
            eligible: true,
        });
    }
    let capture = Some(Capture {
        issued,
        verified,
        offered: resumption
            .as_ref()
            .map(|s| std::sync::Arc::<_>::clone(&s.1)),
    });
    Ok(PreparedClient {
        name,
        resumption,
        capture,
    })
}
