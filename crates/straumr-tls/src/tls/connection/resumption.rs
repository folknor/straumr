//! Resumption evidence: what a client keeps with a session about the
//! server it authenticated, and the rule for offering that session again.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::config::Config;
use super::super::conn::ResumptionSessionKind;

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
    pub(super) chain: Option<crate::tls::CertChain>,
    /// What the server stapled, as it sent it. Kept whole: evidence left
    /// behind here could make a session pass where a full handshake on the
    /// same evidence fails, as with a CRL that revokes a leaf pinned then and
    /// judged by its CA now.
    /// By position in `chain`, on certificates no path needed as well: with
    /// other roots one may.
    pub(super) ocsp: Vec<Option<Vec<u8>>>,
    pub(super) crl: Option<Vec<u8>>,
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
        let Some(name) = config.server_name.as_ref() else {
            return false;
        };
        let time = config
            .verification_time
            .clone()
            .unwrap_or_else(|| crate::x509::Time::from_unix(now));
        // The live handshake's sequence, over all the evidence it captured and
        // the trust configured now. Whether this configuration asks for a
        // stapled CRL does not matter: that decides what is requested, not
        // what a CRL already received says.
        let trust = super::super::conn::peer::Trust {
            roots: &config.roots,
            crls: &config.crls,
            policy: &config.signature_policy,
        };
        let Some(chain) = &evidence.chain else {
            return false;
        };
        // The name counts here even where the configuration exempts it: RFC
        // 8446 section 4.6.1 resumes only if the original certificate is
        // valid for the name now sent. So evidence for another name is
        // never offered, whichever configuration gathered it.
        super::super::conn::peer::verify_server(
            &trust,
            chain,
            super::super::conn::peer::Stapled {
                ocsp: &evidence.ocsp,
                crl: evidence.crl.as_deref(),
            },
            name,
            crate::tls::config::NameCheck::Required,
            &time,
        )
        .is_ok()
    }
}

/// What one client connection takes from its configuration beyond the
/// shared engine configurations: the session it offers (if still usable)
/// and how to capture the next one.
pub(super) struct PreparedClient {
    pub(super) resumption: Option<ResumptionSession>,
    pub(super) capture: Option<Capture>,
}

pub(super) fn prepare_client(cfg: &Config) -> PreparedClient {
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
        return PreparedClient {
            resumption: None,
            capture: None,
        };
    };
    let verified = cfg.server_auth.chain_status();
    let mut resumption = cfg.resumption.clone();
    if resumption
        .as_ref()
        .is_some_and(|s| !s.valid(cfg, issued, verified))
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
    PreparedClient {
        resumption,
        capture,
    }
}
