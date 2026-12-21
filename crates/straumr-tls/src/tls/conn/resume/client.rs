//! Stored client sessions and their eligibility for a later ClientHello.

use crate::tls::Clock;
use crate::tls::ReferenceName;
use crate::tls::SupportedCipherSuite;
use crate::tls::crypto::HashAlg;
use crate::tls::limits::{MAX_SESSION_TICKET_LEN, SESSION_LIFETIME_MAX_12, TICKET_LIFETIME_MAX};
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;

#[derive(Clone)]
pub(crate) enum ResumptionSessionKind {
    Tls13(StoredSession),
    Tls12(StoredSession12),
}

impl ResumptionSessionKind {
    /// Bound the age of the original authentication even across a chain
    /// of renewed tickets. Each ticket also has its own receipt time.
    pub(crate) fn evidence_current(&self, issued: u64, now: u64) -> bool {
        let version = match self {
            Self::Tls13(_) => SessionVersion::Tls13,
            Self::Tls12(s) => s.version(),
        };
        within_lifetime(issued, now, version.max_age())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SessionVersion {
    Tls12 { ems: bool },
    Tls13,
}

impl SessionVersion {
    pub fn max_age(self) -> u32 {
        match self {
            Self::Tls12 { .. } => SESSION_LIFETIME_MAX_12,
            Self::Tls13 => TICKET_LIFETIME_MAX,
        }
    }

    fn lifetime(self, seconds: u32) -> u32 {
        match (self, seconds) {
            // RFC 5077 §3.3 gives no hint. RFC 8446 §4.6.1 requires
            // immediate discard instead, so zero stays zero for TLS 1.3.
            (Self::Tls12 { .. }, 0) => self.max_age(),
            _ => seconds.min(self.max_age()),
        }
    }

    /// Only retain what we can offer in a ClientHello. RFC 7627
    /// resumption is restricted to extended-master-secret sessions.
    fn cacheable(self, ticket: &[u8], seconds: u32) -> bool {
        !matches!(self, Self::Tls12 { ems: false })
            && (1..=MAX_SESSION_TICKET_LEN).contains(&ticket.len())
            && self.lifetime(seconds) > 0
    }
}

fn within_lifetime(start: u64, now: u64, lifetime: u32) -> bool {
    now.checked_sub(start)
        .is_some_and(|age| age < u64::from(lifetime))
}

/// The identity and expiry of a stored ticket. A resumed handshake
/// presents no server certificate, so name and verification mode must match.
#[derive(Clone)]
pub(crate) struct SessionScope {
    pub server_name: Option<ReferenceName>,
    pub chain_status: crate::tls::config::ChainStatus,
    pub ticket: Vec<u8>,
    /// Unix seconds, independent of any pinned certificate time.
    pub received_at: u64,
    pub lifetime_seconds: u32,
}

impl SessionScope {
    pub fn capture(
        version: SessionVersion,
        name: Option<&ReferenceName>,
        verified: crate::tls::config::ChainStatus,
        clock: &dyn Clock,
        ticket: Vec<u8>,
        seconds: u32,
    ) -> Option<Self> {
        if !version.cacheable(&ticket, seconds) {
            return None;
        }
        Some(Self {
            server_name: name.cloned(),
            chain_status: verified,
            ticket,
            received_at: clock.unix_seconds()?,
            lifetime_seconds: seconds,
        })
    }

    fn offerable(
        &self,
        version: SessionVersion,
        name: Option<&ReferenceName>,
        verified: crate::tls::config::ChainStatus,
        now: Option<u64>,
    ) -> bool {
        version.cacheable(&self.ticket, self.lifetime_seconds)
            && self.server_name.as_ref() == name
            && self.chain_status == verified
            && now.is_some_and(|now| {
                within_lifetime(
                    self.received_at,
                    now,
                    version.lifetime(self.lifetime_seconds),
                )
            })
    }
}

impl core::fmt::Debug for SessionScope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionScope")
            .field("server_name", &self.server_name)
            .field("chain_status", &self.chain_status)
            .field(
                "ticket",
                &format_args!("<{} bytes, redacted>", self.ticket.len()),
            )
            .field("received_at", &self.received_at)
            .field("lifetime_seconds", &self.lifetime_seconds)
            .finish()
    }
}

impl StoredSession {
    pub fn offerable(
        &self,
        name: Option<&ReferenceName>,
        verified: crate::tls::config::ChainStatus,
        now: Option<u64>,
    ) -> bool {
        self.scope
            .offerable(SessionVersion::Tls13, name, verified, now)
    }
}

impl StoredSession12 {
    fn version(&self) -> SessionVersion {
        SessionVersion::Tls12 { ems: self.ems_used }
    }

    pub fn offerable(
        &self,
        name: Option<&ReferenceName>,
        verified: crate::tls::config::ChainStatus,
        now: Option<u64>,
    ) -> bool {
        self.cipher_suite
            .is_some_and(|id| id.version() == crate::tls::ProtocolVersion::TLSv1_2)
            && self.scope.offerable(self.version(), name, verified, now)
    }
}

/// A resumable session, returned by [`crate::tls::conn::ClientConnection::take_session`] after a
/// completed handshake. Pass it back via [`crate::tls::conn::ClientConfig::with_session`] to
/// attempt PSK resumption on the next connection to the same server.
///
/// The `Debug` output redacts the PSK and the ticket bytes: the PSK is a
/// long-lived secret (anyone holding it can resume the session and decrypt
/// its 0-RTT data) and the ticket identifies it on the wire.
#[derive(Clone)]
pub(crate) struct StoredSession {
    pub scope: SessionScope,
    /// The PSK derived from `resumption_master_secret` and the ticket's
    /// nonce. Held in a [`Zeroizing`] buffer: a stored session outlives the
    /// connection that minted it (it sits in a cache waiting for a resume),
    /// and anyone holding this value can resume the session and read its
    /// 0-RTT data.
    pub psk: Zeroizing<Vec<u8>>,
    /// Randomizer added to the reported ticket age modulo 2^32 to
    /// avoid linkability across resumptions.
    pub age_add: u32,
    /// `max_early_data_size` from the ticket, when the server advertised
    /// 0-RTT capability.
    pub max_early_data_size: Option<core::num::NonZeroU32>,
    /// Server limit negotiated under the ticket's original keys (RFC 8449).
    pub early_record_limit: Option<crate::tls::RecordSizeLimit>,
    /// ALPN protocol negotiated on the originating connection, if any.
    pub negotiated_alpn: Option<Vec<u8>>,
    /// RFC 8446 §4.6.1: 0-RTT is keyed under this suite, so early data is
    /// only offered - and only accepted - when the resumed handshake lands
    /// on it again. `None` means "unknown" and simply disables 0-RTT.
    pub cipher_suite: Option<SupportedCipherSuite>,
}

impl StoredSession {
    pub(crate) fn hash(&self) -> Option<HashAlg> {
        super::resumption_hash(self.cipher_suite, self.psk.len())
    }
}

impl core::fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoredSession")
            .field("scope", &self.scope)
            .field("psk", &format_args!("<{} bytes, redacted>", self.psk.len()))
            .field("max_early_data_size", &self.max_early_data_size)
            .field("negotiated_alpn", &self.negotiated_alpn)
            .field("cipher_suite", &self.cipher_suite)
            .finish_non_exhaustive()
    }
}

/// A resumable session for the TLS 1.2 client (RFC 5077). Persist this
/// across connections; pass it back via [`crate::tls::conn::ClientConfig12::with_session`] to
/// attempt resumption.
///
/// The `Debug` output redacts the master secret and the ticket bytes.
#[derive(Clone)]
pub(crate) struct StoredSession12 {
    pub scope: SessionScope,
    /// The 48-byte master secret derived on the originating connection - the
    /// resumed handshake's PRF expands this into a fresh key block.
    pub master_secret: crate::tls::secret::MasterSecret,
    /// The cipher-suite of the originating connection. The resumed handshake
    /// MUST pick this same suite.
    pub cipher_suite: Option<SupportedCipherSuite>,
    /// ALPN protocol negotiated on the originating connection, if any.
    pub alpn: Option<Vec<u8>>,
    /// RFC 7627 §5.3 - whether the originating session used Extended Master
    /// Secret. Resumption MUST preserve this status: if `true`, the resumed
    /// handshake's `extended_master_secret` MUST be negotiated; if `false`,
    /// it MUST NOT. Cross-EMS resumption is rejected with
    /// `IllegalParameter`.
    pub ems_used: bool,
}

impl core::fmt::Debug for StoredSession12 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoredSession12")
            .field("scope", &self.scope)
            .field("master_secret", &format_args!("<48 bytes, redacted>"))
            .field("cipher_suite", &self.cipher_suite)
            .field("alpn", &self.alpn)
            .field("ems_used", &self.ems_used)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::conn::{host, resume::FixedClock};

    #[test]
    fn tickets_bind_the_normalized_identity_even_without_sni() {
        use crate::tls::config::ChainStatus::Unchecked;
        for (original, equivalent, different) in [
            ("BÜCHER.example.", "xn--bcher-kva.example", "bucher.example"),
            ("0:0:0:0:0:0:0:1", "::1", "::2"),
            ("127.0.0.1", "127.0.0.1", "::ffff:127.0.0.1"),
        ] {
            for version in [SessionVersion::Tls12 { ems: true }, SessionVersion::Tls13] {
                let scope = SessionScope::capture(
                    version,
                    host(original).as_ref(),
                    Unchecked,
                    &FixedClock(Some(1)),
                    alloc::vec![1],
                    30,
                )
                .unwrap();
                assert!(scope.offerable(version, host(equivalent).as_ref(), Unchecked, Some(2)));
                assert!(!scope.offerable(version, host(different).as_ref(), Unchecked, Some(2)));
                assert!(!scope.offerable(version, None, Unchecked, Some(2)));
            }
        }
    }

    #[test]
    fn session_scope_checks_receipt_and_offer_at_both_age_limits() {
        let tls12 = SessionVersion::Tls12 { ems: true };
        let tls13 = SessionVersion::Tls13;
        let capture = |version, size, lifetime, now| {
            SessionScope::capture(
                version,
                host("Example.org").as_ref(),
                crate::tls::config::ChainStatus::Verified,
                &FixedClock(now),
                alloc::vec![1; size],
                lifetime,
            )
        };
        assert!(capture(SessionVersion::Tls12 { ems: false }, 1, 30, Some(1)).is_none());
        assert!(capture(tls13, 1, 0, Some(1)).is_none());
        for (version, seconds, cap) in [
            (tls12, 0, 86400),
            (tls12, u32::MAX, 86400),
            (tls13, 604800, 604800),
            (tls13, 30, 30),
            (tls12, 30, 30),
        ] {
            assert!(capture(version, 1, seconds, None).is_none());
            assert!(capture(version, 0, seconds, Some(1)).is_none());
            assert!(capture(version, MAX_SESSION_TICKET_LEN + 1, seconds, Some(1)).is_none());
            let mut scope = capture(version, MAX_SESSION_TICKET_LEN, seconds, Some(1)).unwrap();
            let offered = |now| {
                scope.offerable(
                    version,
                    host("example.ORG").as_ref(),
                    crate::tls::config::ChainStatus::Verified,
                    now,
                )
            };
            assert!(offered(Some(1)));
            assert!(offered(Some(cap)));
            assert!(!offered(Some(cap + 1)));
            assert!(!offered(Some(0)));
            assert!(!offered(None));
            assert!(!scope.offerable(
                version,
                host("example.org").as_ref(),
                crate::tls::config::ChainStatus::Unchecked,
                Some(1)
            ));
            assert!(!scope.offerable(
                version,
                host("other.org").as_ref(),
                crate::tls::config::ChainStatus::Verified,
                Some(1)
            ));
            scope.ticket.clear();
            assert!(!scope.offerable(
                version,
                host("example.org").as_ref(),
                crate::tls::config::ChainStatus::Verified,
                Some(1)
            ));
        }
    }
}
